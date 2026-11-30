-- =====================================================================
-- lua/waf/header.lua
-- 请求头攻击检测：遍历各请求头值（Cookie 除外，由 cookie 模块处理），
-- 用 data/rules/attack/header.json 的规则逐条匹配（jndi / 扫描器等）。
-- =====================================================================

local store = require "waf.store"

local _M = { name = "header" }

function _M.check(cfg, ctx)
  local rules = store.attack_rules("header")
  if #rules == 0 then return false end

  local disabled = cfg._rules_disabled or {}

  for name, val in pairs(ctx.headers) do
    if name ~= "cookie" then
      local s = val
      if type(s) == "table" then s = table.concat(s, " ") end
      if s and s ~= "" then
        for _, r in ipairs(rules) do
          if r.enabled ~= false and not disabled[r.id] and r.pattern then
            if ngx.re.find(s, r.pattern, "ijo") then
              return true, r.id
            end
          end
        end
      end
    end
  end
  return false
end

return _M
