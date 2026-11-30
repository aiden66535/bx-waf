-- =====================================================================
-- config/config.lua
-- 引擎级配置（不由管理界面修改）。业务配置已迁到 data/*.json，
-- 本文件只保留：数据目录、热加载间隔、日志、冷启动兜底默认。
-- =====================================================================

local _M = {}

-- data/ 目录（Go 后端写、引擎读）。本机测试与线上一致：/www/bxwaf/data/
_M.data_dir = "/www/bxwaf/data/"

-- 热加载间隔（秒）：引擎每隔该秒数重读 data/*.json
_M.reload_interval = 5

-- 拦截响应体默认（可被 global.json 的 denyBody 覆盖）
_M.deny_body = "Forbidden"

-- 日志（引擎级，不进管理界面）
_M.log = {
  file  = "/var/log/nginx/bxwaf.log",
  level = "WARN",
}

-- CC/动态封禁记录：每次首次封禁写一行 JSON，Go 后端读它展示封禁记录
_M.block_log = "/var/log/nginx/bxwaf-block.log"

-- ---------------------------------------------------------------------
-- 冷启动兜底默认：当 data/conf/global.json 读不到/损坏时使用，
-- 保证引擎永远有一份可用配置，不至于裸奔或报错。字段用 JSON 的 camelCase。
-- ---------------------------------------------------------------------
_M.defaults = {
  enabled = true,
  denyStatus = 403,
  denyBody = "Forbidden",
  clientIp = { trustCloudflare = true, trustXff = true },
  modules = {
    pathlen = true, querylen = true, wordpress = true, sqli = true, xss = true,
    args = true, header = true, cookie = true, ua = true, ratelimit = true, geoip = false,
  },
  pathlen = { maxLen = 200 }, querylen = { maxLen = 2048 },
  ua = { blockScanner = true, blockTools = true, blockEmpty = false },
  inspect = { scanUri = true, scanArgs = true, scanBody = true, bodyMaxSize = 262144 },
  wordpress = { patterns = {}, allow = {} },
  ratelimit = { rules = {} },
  cc = {},
  geoip = { enabled = false, mode = "deny", list = {} },
}

return _M
