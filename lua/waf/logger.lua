-- =====================================================================
-- lua/waf/logger.lua
-- 拦截日志：同时写 OpenResty error_log 与独立的 waf.log（JSON 单行）
-- =====================================================================

local _M = {}

local LEVELS = {
  DEBUG = ngx.DEBUG, INFO = ngx.INFO, NOTICE = ngx.NOTICE,
  WARN  = ngx.WARN,  ERR  = ngx.ERR,  CRIT   = ngx.CRIT,
}

-- 极简 JSON 字符串转义
local function esc(s)
  if s == nil then return "" end
  s = tostring(s)
  s = s:gsub('\\', '\\\\'):gsub('"', '\\"'):gsub('\n', ' '):gsub('\r', ' '):gsub('\t', ' ')
  return s
end

function _M.write(cfg, ctx, rule, detail, status)
  local level = LEVELS[cfg.log and cfg.log.level] or ngx.WARN

  -- 1) error_log（1Panel 面板可直接查看）
  ngx.log(level, string.format(
    "[WAF] block rule=%s status=%s ip=%s host=%s method=%s uri=%s detail=%s",
    rule, status, ctx.ip, ctx.host, ctx.method, ctx.raw_uri, detail or ""))

  -- 2) 独立 waf.log（可选）
  local path = cfg.log and cfg.log.file
  if not path then return end

  local line = string.format(
    '{"time":"%s","timeUnix":%s,"ip":"%s","host":"%s","method":"%s","uri":"%s","rule":"%s","detail":"%s","status":%s,"ua":"%s"}\n',
    ngx.localtime(), ngx.time(), esc(ctx.ip), esc(ctx.host), esc(ctx.method),
    esc(ctx.raw_uri), esc(rule), esc(detail), status, esc(ctx.ua))

  -- 拦截是低频事件，直接追加写文件即可
  local f = io.open(path, "a")
  if f then
    local written, err = f:write(line)
    if not written then ngx.log(ngx.ERR, "[WAF] cannot write event log: ", err) end
    f:close()
  else
    ngx.log(ngx.ERR, "[WAF] cannot open event log: ", path)
  end
end

return _M
