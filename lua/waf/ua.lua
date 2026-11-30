-- =====================================================================
-- lua/waf/ua.lua
-- 恶意 User-Agent 检测
--   scanner：攻击/扫描工具（强烈建议拦截）
--   tools  ：命令行/脚本 UA（可能误伤合法调用，可在 config 关闭）
-- =====================================================================

local _M = { name = "ua" }

-- 扫描器 / 攻击工具（含借鉴 1pwaf defaultUaBlack 的扫描器清单）
local SCANNER = [[(?:sqlmap|nikto|nmap|masscan|zgrab|zmeu|nuclei|wpscan|acunetix|netsparker|nessus|openvas|openvas-vt|dirbuster|dirb|gobuster|feroxbuster|ffuf|hydra|arachni|httrack|libwww-perl|fuzz|apache-httpclient|harvest|pangolin|appscan|w3af|skipfish|xsser|whatweb|jaeles|goby|xray|dotdotpwn)]]

-- 通用脚本 / 命令行客户端
local TOOLS = [[(?:curl|wget|python-requests|python-urllib|go-http-client|java/|okhttp|scrapy|httpie|libcurl|guzzlehttp|axios/)]]

function _M.check(cfg, ctx)
  local c  = cfg.ua
  local ua = ctx.ua

  if (not ua or ua == "") then
    if c.block_empty then return true, "empty_ua" end
    return false
  end

  if c.block_scanner and ngx.re.find(ua, SCANNER, "ijo") then
    return true, "scanner"
  end
  if c.block_tools and ngx.re.find(ua, TOOLS, "ijo") then
    return true, "tool"
  end
  return false
end

return _M
