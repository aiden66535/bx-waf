-- =====================================================================
-- lua/waf/pathlen.lua
-- 路径长度限制：URI 路径（不含 ?查询串）超过阈值即拦截。
-- 对应 Cloudflare  len(http.request.uri.path) gt N
-- 阈值 cfg.pathlen.max_len 支持全局默认 + 按站覆盖（见 store.effective）。
-- =====================================================================

local _M = { name = "pathlen" }

function _M.check(cfg, ctx)
  local c = cfg.pathlen
  if not c or not c.max_len or c.max_len <= 0 then return false end
  -- 排除路径：命中(按 URI 路径正则)则不做长度检查，如放行 ^/wp-admin/ 后台
  if type(c.skip_paths) == "table" and ctx.uri and ctx.uri ~= "" then
    for _, pat in ipairs(c.skip_paths) do
      if ngx.re.find(ctx.uri, pat, "ijo") then return false end
    end
  end
  local n = #(ctx.uri or "")
  if n > c.max_len then
    return true, "path_len=" .. n .. "/" .. c.max_len
  end
  return false
end

return _M
