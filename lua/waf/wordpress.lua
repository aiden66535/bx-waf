-- =====================================================================
-- lua/waf/wordpress.lua
-- WordPress / 通用敏感路径防护
-- 命中 config.wordpress.patterns 即拦截；命中 allow 前缀则放行
-- =====================================================================

local _M = { name = "wordpress" }

function _M.check(cfg, ctx)
  local c = cfg.wordpress
  local uri = ctx.uri_lower   -- 已在 init 中转小写

  -- URI 白名单前缀
  for _, prefix in ipairs(c.allow or {}) do
    if uri:sub(1, #prefix) == prefix:lower() then
      return false
    end
  end

  -- 敏感路径匹配（Lua 模式，大小写不敏感由 uri_lower 保证）
  for _, pat in ipairs(c.patterns) do
    if uri:find(pat) then
      return true, pat
    end
  end

  return false
end

return _M
