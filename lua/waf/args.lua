-- =====================================================================
-- lua/waf/args.lua
-- 参数攻击检测：命令执行 / 一句话木马 / 目录穿越 / Log4j jndi / 框架漏洞 /
-- 敏感文件与路径 等。规则见 data/rules/attack/args.json，逐条可开关。
-- 复用 attack.scan 扫描 uri / args / body。
-- =====================================================================

local store  = require "waf.store"
local attack = require "waf.attack"

local _M = { name = "args" }

function _M.check(cfg, ctx)
  return attack.scan(cfg, ctx, store.attack_rules("args"))
end

return _M
