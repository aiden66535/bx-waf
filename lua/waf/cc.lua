-- =====================================================================
-- lua/waf/cc.lua
-- CC 防护（频率限制）：对来源 IP 计数，超阈值即封禁一段时间。
--   access ：单位窗口内访问次数超限（mode=url 按单 URL 计，否则按 IP 总计）
--   attack ：单位窗口内被 WAF 拦截次数超限
--   notFound：404 频率（在 header_filter 阶段统计）
-- 封禁复用动态封禁：写 bxwaf_block，后续请求由 blacklist 模块拦下；
-- 每次“首次”封禁写一行 JSON 到 block_log，供 Go 后端展示封禁记录。
-- =====================================================================

local cjson = require "cjson.safe"

local _M = { name = "cc" }

-- 静态资源扩展名（css/js/图片/字体/媒体等）。access.countStatic=false 时，
-- 命中这些的请求不计入访问频率（避免一个页面的几十个静态资源把频率刷高）。
local STATIC_EXT = [[\.(?:css|js|mjs|map|png|jpe?g|gif|svg|webp|avif|ico|bmp|woff2?|ttf|eot|otf|mp4|webm|ogg|mp3|wav|flv|m4a|m4v|pdf|zip|rar|7z|gz|txt|xml|swf)$]]
local function is_static(uri)
  return uri ~= nil and uri ~= "" and ngx.re.find(uri, STATIC_EXT, "ijo") ~= nil
end

-- cc.notFound.skipPaths uses PCRE regular expressions against the URI path
-- (without the query string). Matching requests still pass through every
-- normal WAF module and access/attack CC checks; they are excluded only from
-- the *404 frequency* counter to avoid banning editors for a broken plugin's
-- repeated static-asset requests.
local function skip_not_found(paths, uri)
  if type(paths) ~= "table" or not uri or uri == "" then return false end
  for _, pattern in ipairs(paths) do
    if type(pattern) == "string" and pattern ~= "" then
      local from = ngx.re.find(uri, pattern, "ijo")
      if from then return true end
    end
  end
  return false
end

local function ban(ip, seconds, reason, host, evidence)
  local dict = ngx.shared.bxwaf_block
  if not (dict and ip and seconds and seconds > 0) then return end

  -- Atomic first writer wins: later blocked requests must neither change the
  -- cause nor renew the expiry without a corresponding new ban event.
  local added, err = dict:add(ip, reason or "cc", seconds)
  if not added then
    if err ~= "exists" then ngx.log(ngx.ERR, "[WAF] cannot create ban: ", err) end
    return
  end

  local path = require("bxwaf_config").block_log
  if not path then return end
  local f = io.open(path, "a")
  if f then
    local row = {
      time = ngx.localtime(),
      timeUnix = ngx.time(),
      host = host or ngx.var.host or "",
      ip = ip,
      reason = reason or "cc",
      duration = seconds,
    }
    if evidence then row.evidence = evidence end
    local written, write_err = f:write((cjson.encode(row) or "{}") .. "\n")
    if not written then ngx.log(ngx.ERR, "[WAF] cannot write ban evidence: ", write_err) end
    f:close()
  else
    ngx.log(ngx.ERR, "[WAF] cannot open ban log: ", path)
  end
end

-- 计数并返回当前值（首次出现时初始化窗口过期）
local function bump(key, window)
  local dict = ngx.shared.bxwaf_cc
  if not dict then return 0 end
  local n, err = dict:incr(key, 1, 0, window)
  if not n then ngx.log(ngx.ERR, "[WAF] CC counter failed: ", err) end
  return n or 0
end

-- Store bounded request samples beside the counter. Keep the first sample and
-- the latest 49; total comes from the atomic counter, never from sample count.
-- Shared-memory pressure/concurrent workers may leave samples incomplete;
-- consumers must display them as samples, not an exact rule distribution.
local function remember(key, n, window, sample)
  local dict = ngx.shared.bxwaf_cc
  if not dict or n <= 0 then return {} end
  sample.time = ngx.localtime()
  sample.timeUnix = ngx.time()
  local data = cjson.encode(sample)
  if n == 1 then dict:set(key .. ":first", data, window) end
  local first = dict:get(key .. ":first")
  if n > 1 then
    dict:set(key .. ":sample:" .. ((n - 2) % 49),
      cjson.encode({ first = first, n = n, sample = sample }), window)
  end
  local samples = {}
  if first then samples[1] = cjson.decode(first) end
  for seq = math.max(2, n - 48), n do
    local item = cjson.decode(dict:get(key .. ":sample:" .. ((seq - 2) % 49)) or "null")
    if type(item) == "table" and item.first == first and item.n == seq then
      samples[#samples + 1] = item.sample
    end
  end
  return samples
end

local function request_sample(ctx, rule, detail, status)
  return { host = ctx.host, method = ctx.method, uri = (ctx.raw_uri or ""):sub(1, 4096),
    ua = (ctx.ua or ""):sub(1, 512), rule = rule, detail = (detail or ""):sub(1, 1024), status = status }
end

local function remember_404(ip, window, host, headers)
  local dict = ngx.shared.bxwaf_cc
  if not (dict and ip and ip ~= "") then return {} end

  local key = "nf:samples:" .. ip
  local samples = cjson.decode(dict:get(key) or "[]") or {}
  samples[#samples + 1] = {
    time = ngx.localtime(),
    timeUnix = ngx.time(),
    host = host or ngx.var.host or "",
    method = ngx.var.request_method or "",
    uri = ngx.var.request_uri or "",
    status = ngx.status,
    ua = headers["user-agent"] or "",
  }

  -- 只保留最近 50 条样本，避免单个恶意 IP 把 shared_dict 撑大。
  local max_samples = 50
  while #samples > max_samples do
    table.remove(samples, 1)
  end
  dict:set(key, cjson.encode(samples) or "[]", window)
  return samples
end

-- 访问频率：每个（非白名单）请求都计数，超阈值封禁并拦截本次
function _M.check_access(cfg, ctx)
  local acc = cfg.cc and cfg.cc.access
  if not acc or not acc.enabled then return false end

  -- 静态资源开关：仅当显式 countStatic=false 时，静态资源请求不计入访问频率
  -- （默认 nil/true → 照常计数，保持向后兼容）。
  if acc.countStatic == false and is_static(ctx.uri) then
    return false
  end

  local key = "acc:" .. ctx.ip
  if acc.mode == "url" then key = key .. ":" .. ctx.uri end

  local n = bump(key, acc.window or 10)
  if n > (acc.threshold or 100) then
    local sample = request_sample(ctx, "cc:access", "access frequency", cfg.deny_status)
    sample.time, sample.timeUnix = ngx.localtime(), ngx.time()
    ban(ctx.ip, acc.blockTime or 600, "cc-access", ctx.host, {
      window = acc.window or 10, threshold = acc.threshold or 100, total = n,
      sampled = true, scope = acc.mode == "url" and "ip-url" or "ip-all-hosts", samples = { sample },
    })
    return true, "access n=" .. n .. "/" .. (acc.threshold or 100)
  end
  return false
end

-- 攻击频率：每次被 WAF 拦截时调用；超阈值封禁该 IP
function _M.count_attack(cfg, ctx, rule, detail, status)
  local atk = cfg.cc and cfg.cc.attack
  if not atk or not atk.enabled then return end
  if rule:match("^blacklist:") or rule:match("^cc:") then return end
  -- New namespace discards legacy counts that included blacklist hits on reload.
  local key = "atk:v2:" .. ctx.ip
  local n = bump(key, atk.window or 60)
  local samples = remember(key, n, atk.window or 60, request_sample(ctx, rule, detail, status))
  if n > (atk.threshold or 10) then
    ban(ctx.ip, atk.blockTime or 600, "cc-attack", ctx.host, {
      window = atk.window or 60, threshold = atk.threshold or 10, total = n,
      sampled = true, scope = "ip-all-hosts", samples = samples,
    })
  end
end

-- 404 频率：在 header_filter 阶段调用，累计 404 响应，超阈值封禁该 IP。
-- 依赖 rewrite 阶段写入的 ngx.ctx.waf_ip。
function _M.on_response()
  if ngx.status ~= 404 then return end
  local ip = ngx.ctx.waf_ip
  if not ip then return end

  local cfg = require("waf.store").effective(ngx.var.host or "")
  local headers = ngx.req.get_headers()
  local is_white, white_kind = require("waf.whitelist").is_white(cfg, {
    ip = ip,
    raw_uri = ngx.var.request_uri or "",
    ua = headers["user-agent"] or "",
  })
  if is_white then
    -- 404 频率发生在 header_filter 阶段，不能只依赖 rewrite 阶段的白名单。
    -- 否则白名单 IP 访问不存在资源时仍会累计 cc-404 并写入动态封禁事件。
    if white_kind == "ip" and ngx.shared.bxwaf_block then
      ngx.shared.bxwaf_block:delete(ip)
    end
    return
  end

  local nf = cfg.cc and cfg.cc.notFound
  if not nf or not nf.enabled then return end

  if skip_not_found(nf.skipPaths, ngx.var.uri or "") then return end

  local window = nf.window or 10
  local threshold = nf.threshold or 30
  local samples = remember_404(ip, window, ngx.var.host or "", headers)
  local n = bump("nf:" .. ip, window)
  if n > threshold then
    ban(ip, nf.blockTime or 600, "cc-404", ngx.var.host or "", {
      window = window,
      threshold = threshold,
      total = n,
      samples = samples,
    })
  end
end

return _M
