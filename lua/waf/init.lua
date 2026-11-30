-- =====================================================================
-- lua/waf/init.lua
-- WAF 入口：取生效配置(store) → 构建上下文 → 按序检测 → 命中即拦截
--
-- 在 nginx 中通过 rewrite_by_lua 调用（见 conf/waf.conf）：
--   rewrite_by_lua_block { require("waf.init").check() }
-- =====================================================================

local util  = require "waf.util"
local store = require "waf.store"

local whitelist = require "waf.whitelist"
local blacklist = require "waf.blacklist"
local pathlen   = require "waf.pathlen"
local querylen  = require "waf.querylen"
local wordpress = require "waf.wordpress"
local sqli      = require "waf.sqli"
local xss       = require "waf.xss"
local ua        = require "waf.ua"
local ratelimit = require "waf.ratelimit"
local geoip     = require "waf.geoip"
local cc        = require "waf.cc"
local args      = require "waf.args"
local header    = require "waf.header"
local cookie    = require "waf.cookie"

local _M = { _VERSION = "2.0.0" }

-- 受 modules 开关控制的检测链（黑白名单在下方单独处理，不在此链内）
local CHAIN = {
  { mod = pathlen,   key = "pathlen"   },
  { mod = querylen,  key = "querylen"  },
  { mod = wordpress, key = "wordpress" },
  { mod = ua,        key = "ua"        },
  { mod = sqli,      key = "sqli"      },
  { mod = xss,       key = "xss"       },
  { mod = args,      key = "args"      },
  { mod = header,    key = "header"    },
  { mod = cookie,    key = "cookie"    },
  { mod = ratelimit, key = "ratelimit" },
  { mod = geoip,     key = "geoip"     },
}

-- 构建请求上下文（每请求一次，供所有模块共享）。cfg 提供真实IP/body 的判定参数。
local function build_ctx(cfg)
  local headers = ngx.req.get_headers()
  local raw_uri = ngx.var.request_uri or ""
  local uri     = ngx.var.uri or ""
  local args    = ngx.var.args or ""

  local ctx = {
    headers      = headers,
    ip           = util.client_ip(cfg, headers),
    host         = ngx.var.host or "",
    method       = ngx.req.get_method() or "",
    raw_uri      = raw_uri,
    uri          = uri,
    uri_lower    = uri:lower(),
    args         = args,
    ua           = headers["user-agent"] or "",
    uri_decoded  = util.decode(raw_uri),
    args_decoded = util.decode(args),
    body         = nil,
  }

  if cfg.inspect.scan_body and (ctx.method == "POST" or ctx.method == "PUT") then
    local clen = tonumber(headers["content-length"] or 0) or 0
    if clen > 0 and clen <= cfg.inspect.body_max_size then
      ngx.req.read_body()
      local data = ngx.req.get_body_data()
      if data then ctx.body = util.decode(data) end
    end
  end

  return ctx
end

function _M.check()
  local action, cfg
  local ok, err = pcall(function()
    local host = ngx.var.host or ""
    cfg = store.effective(host)
    if not cfg.enabled then return end

    local ctx = build_ctx(cfg)
    ngx.ctx.waf_ip = ctx.ip   -- 供 header_filter 阶段(404频率)用；内部子请求也要设置

    -- 内部子请求（如 error_page 404→/404.html、目录→/index.html 的内部重定向）：
    -- 客户端真实请求已在主请求走过检测/CC计数，这里只补 waf_ip 供 header_filter，
    -- 其余检测与 CC 计数跳过，避免重复计数（尤其 CC 访问频率）且省开销。
    -- 注意 waf_ip 必须在此之前设置：error_page 的 header_filter 跑在子请求上下文，
    -- ngx.ctx 不与主请求共享，若不设则 404 频率统计取不到 IP。
    if ngx.req.is_internal() then return end

    -- 白名单：命中直接放行（由 ip_white.json 的 enabled 控制）。
    -- IP 白名单还会顺手清理动态封禁，避免“已加白但后台仍显示封禁中”的脏状态。
    local is_white, white_kind = whitelist.is_white(cfg, ctx)
    if is_white then
      if white_kind == "ip" and ngx.shared.bxwaf_block then
        ngx.shared.bxwaf_block:delete(ctx.ip)
      end
      return
    end

    -- 黑名单：始终参与（含 CC 封禁写入的 bxwaf_block）
    local b, d, s = blacklist.check(cfg, ctx)
    if b then
      action = { ctx = ctx, name = blacklist.name, detail = d, status = s }
      return
    end

    -- CC 访问频率：超阈值即封禁并拦截本次
    local ccblocked, ccdetail = cc.check_access(cfg, ctx)
    if ccblocked then
      action = { ctx = ctx, name = cc.name, detail = ccdetail, status = cfg.deny_status }
      return
    end

    -- 受 modules 开关控制的检测链
    for _, item in ipairs(CHAIN) do
      if cfg.modules[item.key] then
        local blocked, detail, status = item.mod.check(cfg, ctx)
        if blocked then
          action = { ctx = ctx, name = item.mod.name, detail = detail, status = status }
          return
        end
      end
    end
  end)

  -- WAF 自身出错时绝不阻断业务（fail-open），仅记录
  if not ok then
    ngx.log(ngx.ERR, "[WAF] internal error: ", tostring(err))
    return
  end

  if action then
    -- 攻击类拦截计入 CC 攻击频率（CC 自身触发的不再计）
    if action.name ~= cc.name and action.name ~= blacklist.name then
      cc.count_attack(cfg, action.ctx, action.name .. ":" .. (action.detail or ""),
        action.detail, action.status or cfg.deny_status)
    end
    return util.deny(cfg, action.ctx,
      action.name .. ":" .. (action.detail or ""), action.detail, action.status)
  end
end

function _M.preload()
  return _M
end

return _M
