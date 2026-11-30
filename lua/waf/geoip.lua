-- =====================================================================
-- lua/waf/geoip.lua
-- 国家限制（可选，默认关闭）
--
-- 本模块不直接解析 IP 归属，而是读取 nginx 侧由 geoip2 模块写入的变量。
-- 需要在 OpenResty 已加载 ngx_http_geoip2_module 且在 http{} 配置：
--
--   geoip2 /usr/local/openresty/conf/GeoLite2-Country.mmdb {
--       $waf_country source=$remote_addr country iso_code;
--   }
--
-- 变量名需与 config.geoip.var 保持一致（默认 waf_country）。
-- 若变量不存在或为空（未配置 geoip2），本模块安全跳过、不拦截。
-- =====================================================================

local _M = { name = "geoip" }

local function in_list(code, list)
  for _, c in ipairs(list) do
    if c == code then return true end
  end
  return false
end

function _M.check(cfg, ctx)
  local g = cfg.geoip
  local code = ngx.var[g.var]
  if not code or code == "" then
    return false   -- 未取得国家码，跳过
  end

  if g.mode == "allow" then
    -- 白名单模式：不在列表 -> 拦截
    if not in_list(code, g.list) then
      return true, "country=" .. code
    end
  else
    -- 黑名单模式：在列表 -> 拦截
    if in_list(code, g.list) then
      return true, "country=" .. code
    end
  end
  return false
end

return _M
