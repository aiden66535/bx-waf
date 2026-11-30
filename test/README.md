# OpenResty 引擎回归测试

需要本机 Docker（含 Compose）已启动，并安装 curl。测试只访问 `127.0.0.1:18080`；该端口以及容器名 `waf-gateway`、`waf-backend` 必须空闲。请勿在这些名字被业务容器使用的服务器上运行。

从引擎仓库根目录执行：

```bash
./test/run-tests.sh
```

脚本启动两个临时 OpenResty 容器，gateway 加载当前仓库的真实 Lua 代码，backend 模拟网站响应。测试通过返回退出码 0；失败返回非 0，适合加入 CI。结束、失败或 Ctrl+C 时会自动拆除容器。日志保留在 `test/logs/`，方便排查。

`test/fixtures/global.json` 和 `sites/` 作为只读挂载覆盖容器内配置。脚本不会编辑仓库的部署配置；每次重建测试容器，清空共享内存里的计数和临时封禁，确保可以连续重复测试。

## 覆盖行为

- 正常请求和真实源站回显。
- SQLi、XSS、WordPress 敏感路径、恶意/工具 UA、超长路径。
- WordPress 登录接口和站点级接口的限频边界。
- rewrite 阶段 WAF 与 access 阶段 Lua 的共存。
- 带 `?ver=4.3.4` 的 Elementor JS 连续四次 404，仍不会触发 CC-404 封禁。
- 排除路径仍执行 SQLi 和恶意 UA 检测。
- 普通路径前三次 404，第四次 403；随后正常页面也被动态封禁。
- 敏感路径、XSS、SQLi 三次基础命中触发 cc-attack；验证封禁日志保存首条规则、触发规则及当时的计数、窗口和阈值。
- 黑名单后续拦截不再增加攻击计数；404/访问封禁后持续请求不会把原原因改成 cc-attack。

固定配置里的 CC-404 阈值为 60 秒内 2 次（超过阈值封禁）。第 3 次响应保持源站的 404，响应阶段创建封禁，第 4 次请求才返回 403。这些阈值只用于测试。

## 指定镜像与排查

默认镜像为 `openresty/openresty:1.27.1.2-5-alpine`。验证与生产环境一致的版本时，明确指定部署镜像（该镜像需提供 `openresty` 命令）：

```bash
OPENRESTY_IMAGE=1panel/openresty:1.31.1.1-0-noble ./test/run-tests.sh
```

保留容器用于手动排查：

```bash
KEEP_UP=1 ./test/run-tests.sh
docker compose -f test/docker-compose.yml logs --tail 50 gateway
docker compose -f test/docker-compose.yml down
```

KEEP_UP 保留的是已执行完整测试、最后已动态封禁测试客户端的容器。需要重新测试时直接再次运行脚本，脚本会重建容器。
