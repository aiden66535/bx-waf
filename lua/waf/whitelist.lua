-- =====================================================================
-- lua/waf/whitelist.lua
-- 白名单：命中则整个 WAF 直接放行（最高优先级）
--   ip_white  ：IP / CIDR
--   url_white ：URL 正则（匹配 request_uri）
--   ua_white  ：User-Agent 正则
-- 名单来自 data/rules/*_white.json（经 store 热加载）
-- =====================================================================

local store = require "waf.store"

local _M = { name = "whitelist" }

function _M.is_white(_cfg, ctx)
  if store.ip_match_list("ip_white", ctx.ip) then return true, "ip" end
  if store.str_match_list("url_white", ctx.raw_uri) then return true, "url" end
  if store.str_match_list("ua_white", ctx.ua) then return true, "ua" end
  return false
end

return _M
