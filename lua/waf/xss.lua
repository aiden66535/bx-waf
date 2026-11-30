-- =====================================================================
-- lua/waf/xss.lua
-- XSS 检测：遍历 data/rules/attack/xss.json 中已启用的规则逐条匹配
-- （规则列表化后，管理界面可单条开关）
-- =====================================================================

local store  = require "waf.store"
local attack = require "waf.attack"

local _M = { name = "xss" }

function _M.check(cfg, ctx)
  return attack.scan(cfg, ctx, store.attack_rules("xss"))
end

return _M
