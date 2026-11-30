#!/usr/bin/env bash
# =====================================================================
# test/run-tests.sh —— 一键：启动 compose -> 等待就绪 -> 跑攻击用例 -> 拆除
#
#   ./run-tests.sh                 # 默认镜像（openresty 1.27.1.2-5-alpine）
#   OPENRESTY_IMAGE=1panel/openresty:1.27.1.2-5-1-focal ./run-tests.sh
#   KEEP_UP=1 ./run-tests.sh       # 测完不拆除，便于手动调试
# =====================================================================
set -uo pipefail
cd "$(dirname "$0")"

export OPENRESTY_IMAGE="${OPENRESTY_IMAGE:-openresty/openresty:1.27.1.2-5-alpine}"
COMPOSE="docker compose -f docker-compose.yml"
URL="http://127.0.0.1:18080"

c()   { curl -s --max-time 10 --noproxy '*' -o /dev/null -w '%{http_code}' "$@"; }
body(){ curl -s --max-time 10 --noproxy '*' "$@"; }
hdrs(){ curl -s --max-time 10 --noproxy '*' -D - -o /dev/null "$@"; }

cleanup() {
  local result=$?
  trap - EXIT
  if [ "${KEEP_UP:-}" != "1" ]; then
    echo "拆除测试环境..."
    $COMPOSE down || true
  else
    echo "测试容器已保留；清理：docker compose -f test/docker-compose.yml down"
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "镜像: $OPENRESTY_IMAGE"
echo "启动测试环境..."
$COMPOSE up -d --force-recreate || { echo "compose 启动失败"; exit 1; }

echo "等待网关就绪..."
ready=$(curl -s --noproxy '*' --retry 40 --retry-connrefused --retry-delay 1 \
        --retry-max-time 50 --max-time 3 -o /dev/null -w '%{http_code}' \
        -A 'Mozilla/5.0' "$URL/")
if [ "$ready" != "200" ]; then
  echo "网关未就绪 (code=$ready)，最近日志："
  $COMPOSE logs gateway 2>&1 | tail -30
  exit 1
fi

pass=0; fail=0
chk(){ if [ "$2" = "$3" ]; then echo "  ✅ $1 -> $2"; pass=$((pass+1));
       else echo "  ❌ $1 -> $2 (期望 $3)"; fail=$((fail+1)); fi; }

echo "---- 拦截用例 ----"
chk "正常请求"        "$(c -A 'Mozilla/5.0' $URL/)" 200
chk "SQLi"            "$(c -A 'Mozilla/5.0' "$URL/?id=1%20union%20select%201,2")" 403
chk "XSS"             "$(c -A 'Mozilla/5.0' "$URL/?q=%3Cscript%3Ealert(1)%3C/script%3E")" 403
chk "WP xmlrpc"       "$(c -A 'Mozilla/5.0' $URL/xmlrpc.php)" 403
chk "WP .env"         "$(c -A 'Mozilla/5.0' $URL/.env)" 403
chk "恶意UA sqlmap"   "$(c -A 'sqlmap/1.5' $URL/)" 403
chk "工具UA curl"     "$(c -A 'curl/8.0' $URL/)" 403
chk "超长URL"         "$(c -A 'Mozilla/5.0' "$URL/$(printf 'a%.0s' $(seq 1 320))")" 403

echo "---- 限速：POST /wp-login.php (limit=10/60s) ----"
first429=""
for i in $(seq 1 12); do
  r=$(c -A 'Mozilla/5.0' -X POST $URL/wp-login.php)
  [ "$r" = "429" ] && [ -z "$first429" ] && first429=$i
  printf "%s " "$r"
done
echo ""
if [ "$first429" = "11" ]; then echo "  ✅ 第 11 次开始 429"; pass=$((pass+1));
else echo "  ❌ 首次 429 在第 ${first429:-未触发}（期望 11）"; fail=$((fail+1)); fi

echo "---- 站点级接口防护：POST /api/login (limit=2/60s) ----"
first429=""
for i in $(seq 1 3); do
  r=$(c -A 'Mozilla/5.0' -X POST $URL/api/login)
  [ "$r" = "429" ] && [ -z "$first429" ] && first429=$i
  printf "%s " "$r"
done
echo ""
if [ "$first429" = "3" ]; then echo "  ✅ 当前域名接口规则第 3 次开始 429"; pass=$((pass+1));
else echo "  ❌ 首次 429 在第 ${first429:-未触发}（期望 3）"; fail=$((fail+1)); fi

echo "---- 共存验证（与 access 阶段 Lua 并存）----"
oh=$(hdrs -A 'Mozilla/5.0' $URL/ | grep -i 'X-Other-WAF' | tr -d '\r')
if echo "$oh" | grep -qi passed; then echo "  ✅ 放行请求经过 access 阶段: ${oh}"; pass=$((pass+1));
else echo "  ❌ 未检测到 access 阶段共存头"; fail=$((fail+1)); fi

echo "---- 后端回显（确认确实反代到 backend）----"
chk "源站回显" "$(body -A 'Mozilla/5.0' $URL/hello)" 'backend-ok uri=/hello'

echo "---- CC-404：排除路径仅跳过 404 计数 ----"
asset="$URL/wp-content/plugins/elementor/assets/js/admin-modules.min.js?ver=4.3.4"
for i in 1 2 3 4; do
  chk "Elementor 资源第 $i 次仍为源站 404" "$(c -A 'Mozilla/5.0' "$asset")" 404
done
chk "资源 404 后正常页面未被封禁" "$(c -A 'Mozilla/5.0' "$URL/hello")" 200
chk "排除路径仍执行 SQLi 检测" "$(c -A 'Mozilla/5.0' "$URL/wp-content/plugins/elementor/assets/js/admin-modules.min.js?id=1%20union%20select%201,2")" 403
chk "排除路径仍执行恶意 UA 检测" "$(c -A 'sqlmap/1.5' "$asset")" 403

# Fixed fixture: threshold=2. The third real 404 establishes the ban in
# header_filter; only the next request is intercepted by the blacklist.
echo "---- CC-404：普通 404 达阈值后仍封禁 ----"
for i in 1 2 3; do
  chk "普通路径第 $i 次源站 404" "$(c -A 'Mozilla/5.0' "$URL/nf404")" 404
done
chk "普通路径第 4 次动态封禁" "$(c -A 'Mozilla/5.0' "$URL/nf404")" 403
chk "封禁后正常页面也拦截" "$(c -A 'Mozilla/5.0' "$URL/hello")" 403

echo "==================================="
echo "---- CC 攻击证据与黑名单计数回归 ----"
chk "首条基础规则：敏感路径" "$(c -H 'Host: attack-test.local' -H 'CF-Connecting-IP: 198.51.100.10' -A 'Mozilla/5.0' "$URL/.env")" 403
chk "第二条基础规则：XSS" "$(c -H 'Host: attack-test.local' -H 'CF-Connecting-IP: 198.51.100.10' -A 'Mozilla/5.0' "$URL/?q=%3Cscript%3Ealert(1)%3C/script%3E")" 403
chk "第三条基础规则：SQLi 达到封禁条件" "$(c -H 'Host: attack-test.local' -H 'CF-Connecting-IP: 198.51.100.10' -A 'Mozilla/5.0' "$URL/?id=1%20union%20select%201,2")" 403
for i in 1 2 3 4; do
  chk "封禁后第 $i 次仍拦截" "$(c -H 'Host: attack-test.local' -H 'CF-Connecting-IP: 198.51.100.10' -A 'Mozilla/5.0' "$URL/hello")" 403
done
for i in 1 2 3; do
  chk "404 原因测试 $i" "$(c -H 'Host: attack-test.local' -H 'CF-Connecting-IP: 198.51.100.11' -A 'Mozilla/5.0' "$URL/nf404")" 404
done
for i in 1 2 3 4; do
  chk "404 封禁后不升级攻击 $i" "$(c -H 'Host: attack-test.local' -H 'CF-Connecting-IP: 198.51.100.11' -A 'Mozilla/5.0' "$URL/hello")" 403
done
for i in 1 2; do
  chk "访问计数测试 $i" "$(c -H 'Host: access-test.local' -H 'CF-Connecting-IP: 198.51.100.12' -A 'Mozilla/5.0' "$URL/hello")" 200
done
for i in 1 2 3 4; do
  chk "访问封禁后不升级攻击 $i" "$(c -H 'Host: access-test.local' -H 'CF-Connecting-IP: 198.51.100.12' -A 'Mozilla/5.0' "$URL/hello")" 403
done
chk "真实共享计数、封禁原因与首条/触发规则证据" "$(body -H 'CF-Connecting-IP: 198.51.100.20' -A 'Mozilla/5.0' "$URL/__test/cc-evidence")" cc-evidence-ok

echo "结果: PASS=$pass  FAIL=$fail"
echo "---- bxwaf.log 末尾 ----"
$COMPOSE exec -T gateway sh -c 'tail -3 /var/log/nginx/bxwaf.log 2>/dev/null' || true

[ "$fail" = "0" ]
