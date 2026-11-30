-- =====================================================================
-- lua/waf/store.lua
-- 配置存储与热加载：把 data/*.json 读进 worker 缓存，定时重载。
--
-- Go 后端只管写 data/*.json，本模块每 N 秒重读，无需 reload OpenResty。
-- 对外提供：
--   store.global()            全局配置(原始 JSON)
--   store.site(host)          站点配置(原始 JSON 或 nil)
--   store.effective(host)     生效配置(站点覆盖全局，结构与旧 config.lua 同构)
--   store.attack_rules(type)  该类型已启用的攻击规则数组
--   store.ip_match_list(kind, ip)  IP 是否命中某名单(kind: ip_black/ip_white)
--   store.list(kind)          原始名单对象
-- =====================================================================

local cjson  = require "cjson.safe"
local config = require "bxwaf_config"

local _M = {}

local DATA     = config.data_dir or "/www/bxwaf/data/"
local INTERVAL = config.reload_interval or 5
local DEFAULTS = config.defaults or {}

local ATTACK_TYPES = { "sql", "xss", "args", "url", "http", "cookie", "header", "ua", "other" }
local LIST_KINDS   = { "ip_black", "ip_white", "url_black", "url_white", "ua_black", "ua_white", "ip_group" }

-- worker 级缓存（每个 worker 各自持有，各自定时重载，最终一致）
local cache = { global = nil, attack = {}, lists = {}, sites = {}, eff = {}, unban = {} }
local started = false

local function read_json(path)
  local f = io.open(path, "r")
  if not f then return nil end
  local s = f:read("*a")
  f:close()
  if not s or s == "" then return nil end
  return cjson.decode(s)   -- 解析失败返回 nil
end

local function load_all()
  local g = read_json(DATA .. "conf/global.json")
  if g then cache.global = g end   -- 读失败保留旧值，不清空

  for _, t in ipairs(ATTACK_TYPES) do
    cache.attack[t] = read_json(DATA .. "rules/attack/" .. t .. ".json")
                      or { enabled = false, rules = {} }
  end
  for _, k in ipairs(LIST_KINDS) do
    cache.lists[k] = read_json(DATA .. "rules/" .. k .. ".json")
                     or { enabled = false, entries = {} }
  end

  -- 解封名单：{ "ip": until_unix_ts }，后端「解封」写入，引擎放行并移除动态封禁(未过期时)
  cache.unban = read_json(DATA .. "rules/dynamic_unban.json") or {}

  cache.sites = {}   -- 站点按需懒加载
  cache.eff   = {}   -- 生效配置缓存失效
end

-- 该 IP 是否在解封名单内且未过期（供 blacklist 动态封禁检查调用）。
-- 总在 effective() 之后调用（cache 已由 ensure_started 加载），故此处不再 ensure_started。
function _M.is_unbanned(ip)
  local until_ts = ip and cache.unban and cache.unban[ip]
  return until_ts ~= nil and ngx.time() < tonumber(until_ts)
end

local function ensure_started()
  if started then return end
  started = true
  load_all()
  local ok, err = ngx.timer.every(INTERVAL, function()
    local pok, perr = pcall(load_all)
    if not pok then ngx.log(ngx.ERR, "[WAF] store reload error: ", tostring(perr)) end
  end)
  if not ok then ngx.log(ngx.ERR, "[WAF] store timer error: ", tostring(err)) end
end

function _M.global()
  ensure_started()
  return cache.global or DEFAULTS
end

function _M.site(host)
  ensure_started()
  if not host or host == "" then return nil end
  local cached = cache.sites[host]
  if cached ~= nil then
    if cached == false then return nil end
    return cached
  end
  local s = read_json(DATA .. "sites/" .. host .. "/config.json")
  cache.sites[host] = s or false   -- false 表示"查过、不存在"，避免每请求读盘
  return s
end

function _M.attack_rules(t)
  ensure_started()
  local grp = cache.attack[t]
  if not grp or grp.enabled == false then return {} end
  return grp.rules or {}
end

-- 字符串名单匹配（URL / UA）：entry.value 作为正则，匹配传入字符串
function _M.str_match_list(kind, s)
  ensure_started()
  local l = cache.lists[kind]
  if not l or l.enabled == false or not s or s == "" then return false end
  for _, e in ipairs(l.entries or {}) do
    if e.enabled ~= false and e.value and e.value ~= "" then
      if ngx.re.find(s, e.value, "ijo") then return true end
    end
  end
  return false
end

function _M.list(kind)
  ensure_started()
  return cache.lists[kind] or { enabled = false, entries = {} }
end

function _M.ip_match_list(kind, ip)
  ensure_started()
  local l = cache.lists[kind]
  if not l or l.enabled == false or not ip then return false end
  local util = require "waf.util"
  for _, e in ipairs(l.entries or {}) do
    if e.enabled ~= false and e.value and util.ip_match(ip, e.value) then
      return true
    end
  end
  return false
end

-- nil-safe 取值
local function pick(a, b) if a == nil then return b else return a end end

-- cjson.safe decodes a JSON null as cjson.null (userdata), which is truthy in
-- Lua. Normalise optional JSON arrays before modules iterate over them so a
-- cleared setting from the admin UI never takes the WAF into fail-open mode.
local function array_or_empty(value)
  if type(value) == "table" then return value end
  return {}
end

-- 生效配置：站点覆盖全局，字段名转成旧 config.lua 的 snake_case，
-- 这样 url/ua/wordpress/ratelimit/geoip 等模块内部读取方式无需改动。
local function build_effective(host)
  local g = cache.global or DEFAULTS
  local s = _M.site(host)

  local modules = {}
  for k, v in pairs(g.modules or {}) do modules[k] = v end
  if s and s.modules then
    for k, v in pairs(s.modules) do modules[k] = v end
  end

  local disabled = {}
  if s and s.rulesDisabled then
    for _, id in ipairs(s.rulesDisabled) do disabled[id] = true end
  end

  local ci  = g.clientIp or {}
  local ua  = g.ua or {}
  local ins = g.inspect or {}
  local geo = g.geoip or {}

  -- 按站参数覆盖：站点值存在则用站点值，否则回落全局值，再回落默认。
  -- 用于路径长度 / 查询串长度（每个站阈值可不同）。
  local function site_num(field, default)
    local sv = s and s[field]
    local gv = g[field]
    if sv and sv.maxLen ~= nil then return sv.maxLen end
    if gv and gv.maxLen ~= nil then return gv.maxLen end
    return default
  end

  -- CC 三档：站点覆盖全局（按档合并）。规则字段要合并而不是整档替换，
  -- 否则站点只改阈值会意外丢掉全局 404 排除路径。
  local cc = {}
  for k, v in pairs(g.cc or {}) do cc[k] = v end
  if s and s.cc then
    for k, v in pairs(s.cc) do cc[k] = v end
  end

  local global_nf = (g.cc and g.cc.notFound) or {}
  local site_nf = (s and s.cc and s.cc.notFound) or {}
  local nf = {}
  for k, v in pairs(global_nf) do nf[k] = v end
  for k, v in pairs(site_nf) do nf[k] = v end
  nf.skipPaths = array_or_empty(nf.skipPaths)
  cc.notFound = nf

  -- 频率限制：全局规则 + 站点额外接口规则合并。
  -- 站点规则用于 /api/login、/api/send-code 等敏感接口的域名级保护；
  -- 不替换全局规则，避免站点自定义后丢失 wp-login/xmlrpc 等公共保护。
  local ratelimit_rules = {}
  if g.ratelimit and g.ratelimit.rules then
    for _, r in ipairs(g.ratelimit.rules) do ratelimit_rules[#ratelimit_rules + 1] = r end
  end
  if s and s.ratelimit and s.ratelimit.rules then
    for _, r in ipairs(s.ratelimit.rules) do ratelimit_rules[#ratelimit_rules + 1] = r end
  end

  local site_enabled = (s == nil) or pick(s.enabled, true)

  return {
    enabled     = pick(g.enabled, true) and site_enabled,
    deny_status = g.denyStatus or 403,
    deny_body   = g.denyBody or config.deny_body or "Forbidden",
    trust_cloudflare = pick(ci.trustCloudflare, true),
    trust_xff        = pick(ci.trustXff, true),
    modules = modules,
    -- 路径长度 / 查询串长度：阈值按站覆盖全局（站点优先）；
    -- skip_paths 命中(按 URI 路径正则)则不做长度检查——用于放行 WP 后台等长路径/长参数。
    pathlen  = { max_len = site_num("pathlen", 0),
                 skip_paths = array_or_empty(g.pathlen and g.pathlen.skipPaths) },
    querylen = { max_len = site_num("querylen", 0),
                 skip_paths = array_or_empty(g.querylen and g.querylen.skipPaths) },
    ua  = { block_scanner = pick(ua.blockScanner, true),
            block_tools   = pick(ua.blockTools, true),
            block_empty   = pick(ua.blockEmpty, false) },
    inspect = { scan_uri = pick(ins.scanUri, true),
                scan_args = pick(ins.scanArgs, true),
                scan_body = pick(ins.scanBody, true),
                body_max_size = ins.bodyMaxSize or 262144,
                -- 命中这些路径正则时不扫 POST body（默认 WP 后台/REST，避免误伤运营内容）
                skip_body_paths = ins.skipBodyPaths or { "^/wp-admin/", "^/wp-json/" } },
    wordpress = g.wordpress or { patterns = {}, allow = {} },
    ratelimit = { rules = ratelimit_rules },
    geoip = { var = geo.var or "waf_country", mode = geo.mode or "deny", list = geo.list or {} },
    cc = cc,
    log = config.log,
    _host = host,
    _rules_disabled = disabled,
  }
end

function _M.effective(host)
  ensure_started()
  local key = host or "_"
  local e = cache.eff[key]
  if e then return e end
  e = build_effective(host)
  cache.eff[key] = e
  return e
end

return _M
