-- =====================================================================
-- lua/waf/attack.lua
-- 攻击规则通用扫描器：对 uri/args/body 逐条正则匹配"已启用"的规则。
-- 供 sqli / xss 及后续 args/url/http/cookie/header 等类型复用。
-- =====================================================================

local _M = {}

-- rules: store.attack_rules(type) 返回的规则数组，元素 { id, pattern, enabled }
-- 命中返回 true, 规则id；未命中返回 false
function _M.scan(cfg, ctx, rules)
  if not rules or #rules == 0 then return false end

  local ins      = cfg.inspect
  local disabled = cfg._rules_disabled or {}

  -- body 扫描：CMS 后台/编辑接口(如 /wp-admin/、/wp-json/)的 body 是运营自己写的
  -- 富文本内容，用通用攻击特征扫它必然大量误报 → 命中 skip_body_paths 时不扫 body
  -- （URL/参数仍扫，其它模块不受影响）。
  local scan_body = ins.scan_body
  if scan_body and ins.skip_body_paths and ctx.uri and ctx.uri ~= "" then
    for _, pat in ipairs(ins.skip_body_paths) do
      if ngx.re.find(ctx.uri, pat, "ijo") then
        scan_body = false
        break
      end
    end
  end

  local targets = {}
  if ins.scan_uri  then targets[#targets + 1] = ctx.uri_decoded  end
  if ins.scan_args then targets[#targets + 1] = ctx.args_decoded end
  if scan_body     then targets[#targets + 1] = ctx.body         end

  for _, r in ipairs(rules) do
    if r.enabled ~= false and not disabled[r.id] and r.pattern then
      for _, t in ipairs(targets) do
        if t and t ~= "" and ngx.re.find(t, r.pattern, "ijo") then
          return true, r.id
        end
      end
    end
  end
  return false
end

return _M
