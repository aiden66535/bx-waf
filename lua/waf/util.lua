-- =====================================================================
-- lua/waf/util.lua
-- 通用工具：真实 IP 解析、IPv4 CIDR 匹配、URL 解码、拦截响应
-- =====================================================================

local bit = require "bit"

local _M = {}

-- 取真实客户端 IP（兼容 Cloudflare / 反代）
function _M.client_ip(cfg, headers)
  if cfg.trust_cloudflare then
    local cf = headers["cf-connecting-ip"]
    if cf and cf ~= "" then return cf end
  end
  if cfg.trust_xff then
    local xff = headers["x-forwarded-for"]
    if xff and xff ~= "" then
      -- X-Forwarded-For 可能是 "client, proxy1, proxy2"，取第一个
      if type(xff) == "table" then xff = xff[1] end
      local ip = xff:match("^%s*([^,%s]+)")
      if ip then return ip end
    end
  end
  return ngx.var.remote_addr
end

-- IPv4 点分转 32 位整数；非法返回 nil
local function ipv4_to_long(ip)
  local o1, o2, o3, o4 = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not o1 then return nil end
  o1, o2, o3, o4 = tonumber(o1), tonumber(o2), tonumber(o3), tonumber(o4)
  if o1 > 255 or o2 > 255 or o3 > 255 or o4 > 255 then return nil end
  -- 用 bit 运算保持 32 位语义
  return bit.bor(bit.lshift(o1, 24), bit.lshift(o2, 16), bit.lshift(o3, 8), o4)
end

-- 判断单个 IP 是否匹配某条规则（精确 IP 或 IPv4 CIDR）
-- IPv6 暂只支持精确字符串匹配
function _M.ip_match(ip, rule)
  local base, bits = rule:match("^(.-)/(%d+)$")
  if not base then
    return ip == rule          -- 精确匹配
  end
  bits = tonumber(bits)
  local ipl, basel = ipv4_to_long(ip), ipv4_to_long(base)
  if not ipl or not basel then return false end
  if bits <= 0 then return true end
  if bits >= 32 then return ipl == basel end
  -- 高 bits 位掩码
  local mask = bit.lshift(bit.bnot(0), 32 - bits)
  return bit.band(ipl, mask) == bit.band(basel, mask)
end

-- IP 是否命中名单列表
function _M.ip_in_list(ip, list)
  if not ip then return false end
  for i = 1, #list do
    if _M.ip_match(ip, list[i]) then return true end
  end
  return false
end

-- URL 解码（安全包裹，失败返回原串）
function _M.decode(s)
  if not s or s == "" then return "" end
  local ok, decoded = pcall(ngx.unescape_uri, s)
  if ok and decoded then return decoded end
  return s
end

-- 拦截：写日志并结束请求
function _M.deny(cfg, ctx, rule, detail, status)
  status = status or cfg.deny_status
  require("waf.logger").write(cfg, ctx, rule, detail, status)
  ngx.status = status
  ngx.header["Content-Type"] = "text/plain; charset=utf-8"
  ngx.say(cfg.deny_body or "Forbidden")
  return ngx.exit(status)
end

return _M
