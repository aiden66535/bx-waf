-- =====================================================================
-- lua/waf/cookie.lua
-- Cookie 攻击检测：对 Cookie 头用 data/rules/attack/cookie.json 的规则匹配
-- （扫描器特征 / jndi 等）。
-- =====================================================================

local store = require "waf.store"

local _M = { name = "cookie" }

function _M.check(cfg, ctx)
  local rules = store.attack_rules("cookie")
  if #rules == 0 then return false end

  local ck = ctx.headers["cookie"]
  if not ck or ck == "" then return false end
  if type(ck) == "table" then ck = table.concat(ck, " ") end

  local disabled = cfg._rules_disabled or {}
  for _, r in ipairs(rules) do
    if r.enabled ~= false and not disabled[r.id] and r.pattern then
      if ngx.re.find(ck, r.pattern, "ijo") then
        return true, r.id
      end
    end
  end
  return false
end

return _M
