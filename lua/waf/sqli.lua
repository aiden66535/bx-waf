-- =====================================================================
-- lua/waf/sqli.lua
-- SQL 注入检测：遍历 data/rules/attack/sql.json 中已启用的规则逐条匹配
-- （规则列表化后，管理界面可单条开关）
-- =====================================================================

local store  = require "waf.store"
local attack = require "waf.attack"

local _M = { name = "sqli" }

function _M.check(cfg, ctx)
  return attack.scan(cfg, ctx, store.attack_rules("sql"))
end

return _M
