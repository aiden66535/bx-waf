-- =====================================================================
-- lua/waf/blacklist.lua
-- 黑名单：命中则拦截
--   ip_black  ：IP / CIDR
--   url_black ：URL 正则（匹配 request_uri）
--   ua_black  ：User-Agent 正则
--   + 动态封禁共享内存 bxwaf_block（CC 触发 / Redis / Fail2Ban 写入）
-- 名单来自 data/rules/*_black.json（经 store 热加载）
-- =====================================================================

local store = require "waf.store"

local _M = { name = "blacklist" }

function _M.check(_cfg, ctx)
  if store.ip_match_list("ip_black", ctx.ip) then return true, "ip" end
  if store.str_match_list("url_black", ctx.raw_uri) then return true, "url" end
  if store.str_match_list("ua_black", ctx.ua) then return true, "ua" end

  -- 动态封禁（键为 IP，值为封禁原因）
  local dict = ngx.shared.bxwaf_block
  local reason = dict and dict:get(ctx.ip)
  if reason then
    -- 解封：若该 IP 在解封名单内且未过期，移除封禁并放行本次
    if store.is_unbanned(ctx.ip) then
      dict:delete(ctx.ip)
      return false
    end
    return true, "dynamic:" .. tostring(reason)   -- 详情里显示原因，如 dynamic:cc-attack
  end

  return false
end

return _M
