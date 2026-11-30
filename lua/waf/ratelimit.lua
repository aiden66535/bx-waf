-- =====================================================================
-- lua/waf/ratelimit.lua
-- 基于 IP + 路径的请求频率限制（滑动计数，使用共享内存 waf_rate）
-- 规则见 config.ratelimit.rules，命中超限返回 429
-- =====================================================================

local _M = { name = "ratelimit" }

function _M.check(cfg, ctx)
  local dict = ngx.shared.bxwaf_rate
  if not dict then return false end   -- 未声明共享内存则跳过

  for _, r in ipairs(cfg.ratelimit.rules) do
    -- 方法过滤
    if (not r.methods) or r.methods[ctx.method] then
      -- 路径匹配（针对完整 request_uri，以便匹配 ?s= 这类查询）
      if ngx.re.find(ctx.raw_uri, r.pattern, "ijo") then
        -- 计数维度：域名 + 规则名 + IP。
        -- 同一台服务器跑多个站点时，避免同一个访客 IP 在不同域名的同名接口规则之间串计数。
        local key = "rl:" .. (ctx.host or "_") .. ":" .. r.name .. ":" .. ctx.ip
        local n, err = dict:incr(key, 1)
        if not n then
          -- 首次出现，初始化计数并设置窗口过期
          dict:set(key, 1, r.window)
          n = 1
        end
        if n > r.limit then
          return true, r.name .. " n=" .. n .. "/" .. r.limit, 429
        end
      end
    end
  end
  return false
end

return _M
