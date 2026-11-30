# bxwaf

基于 OpenResty / Lua 的 Web 应用防火墙，面向 WordPress 多站点网关。通过 Nginx 配置接入，在请求进入上游服务前执行规则检测、限频和动态封禁。

项目实现了配置热加载、按域名覆盖、分层 CC 防护和封禁证据记录。引擎可以独立使用，也可以与 Go 节点 Agent、React 管理后台组合部署；当前仓库包含 Lua 引擎及其集成测试。

## 架构

```mermaid
flowchart LR
    Client[客户端] --> Gateway[OpenResty 网关]
    Gateway --> Rewrite[rewrite 阶段：Lua 检测链]
    Rewrite -->|放行| Upstream[WordPress / 其他上游]
    Rewrite -->|命中| Deny[403 / 429 响应]
    Upstream --> Response[header_filter 阶段：404 频率统计]
    Rewrite <--> Shared[lua_shared_dict：计数与动态封禁]
    Response --> Shared
    Config[JSON 配置与规则] --> Store[worker 配置缓存 / 定时重载]
    Store --> Rewrite
    Store --> Response
    Rewrite --> Logs[拦截日志 / 封禁证据]
    Response --> Logs
```

引擎分为三个部分：

| 部分 | 主要文件 | 职责 |
| --- | --- | --- |
| 接入与调度 | `conf/waf.conf`、`lua/waf/init.lua` | 注册 Nginx 阶段回调、构建请求上下文、按顺序调用检测模块 |
| 配置与检测 | `store.lua`、`attack.lua` 和各规则模块 | 缓存 JSON 配置、合并站点设置、匹配攻击规则 |
| 状态与记录 | `cc.lua`、`blacklist.lua`、`logger.lua` | 共享计数、临时封禁、记录命中规则与触发证据 |

### 请求处理

请求检测顺序由 `lua/waf/init.lua` 定义：

```text
全局与站点开关 → 内部请求处理 → 白名单 → 黑名单 / 动态封禁
→ CC 访问频率 → 路径与查询串长度 → WordPress 敏感路径
→ User-Agent → SQLi / XSS / 命令与穿越特征 → Header / Cookie
→ 路径限频 → 可选国家限制 → 上游服务
```

白名单命中会提前放行；检测链命中后记录规则并返回拦截响应。基础规则命中可以进一步累计到 CC 攻击计数，黑名单与 CC 自身的拦截不会再次累计为攻击。上游返回 404 时，在响应头阶段另行统计 404 频率。

Lua 代码使用 `rewrite` 和 `header_filter` 阶段，便于与占用 `access` 阶段的组件组合。若现有配置已经声明同阶段 Lua 回调，或在 `server` / `location` 层覆盖了回调，需要先确认指令冲突与继承关系。

## 防护能力

| 能力 | 实现方式 |
| --- | --- |
| 攻击特征检测 | 对 URI、查询参数及受大小限制的内存请求体执行可配置正则匹配，覆盖 SQLi、XSS、命令执行及目录穿越等特征 |
| WordPress 防护 | 检测敏感文件和入口路径；支持按路径排除请求体扫描，降低编辑器富文本误报 |
| 黑白名单 | IP / IPv4 CIDR、URL 和 User-Agent；IPv6 支持精确地址匹配 |
| 长度限制 | 分别限制路径和查询串长度，支持排除路径及按站点设置阈值 |
| 路径限频 | 按规则约束接口请求次数，支持请求方法限制和站点附加规则 |
| CC 防护 | 访问频率、基础规则命中频率、404 频率三档；支持静态资源访问计数开关和 404 排除路径 |
| 动态封禁 | 基于共享内存设置过期封禁，保留首次原因；已封禁请求不会刷新有效期 |
| 封禁排查 | 保存触发时窗口、阈值、总计数和请求样本，记录规则、URI、域名及时间 |

国家限制模块依赖 Nginx 提供国家码变量，默认关闭；仓库不包含 IP 地理数据库。

## 配置与热加载

```text
data/
├── conf/global.json              # 全局开关、检测参数与 CC 设置
├── sites/<host>/config.json      # 按域名覆盖模块、阈值及规则设置
└── rules/
    ├── *_black.json              # 黑名单
    ├── *_white.json              # 白名单
    ├── dynamic_unban.json        # 临时解封记录（按需创建）
    └── attack/*.json             # 逐条可启停的攻击规则
```

`config/bxwaf_config.lua` 管理数据目录、日志路径、冷启动默认值和重载周期。默认每 5 秒读取配置与规则，清理生效配置缓存；修改业务 JSON 通常无需 reload。替换 Lua 代码后需要 reload，使新 worker 加载新模块。

站点可覆盖模块开关、路径/查询串长度、CC 档位，以及禁用指定规则。站点附加接口限频规则与全局规则合并。不同配置字段的合并方式以 `store.lua` 为准。

例如，避免 Elementor 缺失资源反复返回 404 导致运营人员被封禁，可设置：

```json
{
  "cc": {
    "notFound": {
      "enabled": true,
      "window": 60,
      "threshold": 100,
      "blockTime": 600,
      "skipPaths": [
        "^/wp-content/plugins/(?:elementor|elementor-pro)/assets/"
      ]
    }
  }
}
```

将对应字段合并到完整的 `global.json` 中。命中 `skipPaths` 只跳过 404 频率统计，其他 WAF 检测仍然执行。

## 日志与封禁证据

- `bxwaf.log`：每次拦截的 JSON 行日志，包含客户端 IP、域名、方法、URI、命中规则、状态及 User-Agent。
- `bxwaf-block.log`：首次动态封禁事件及触发证据。
- OpenResty `error_log`：检测异常、拦截摘要和文件写入失败信息。

CC 攻击封禁保存精确触发计数，以及首条和近期请求样本，最多 50 条。样本用于说明命中原因，其规则与 URI 分布不等于全部请求的分布。新日志同时记录 Unix 秒，便于跨时区查询。攻击计数按同一节点的来源 IP 跨域名累计，动态封禁状态由该节点的 worker 共享。

引擎只负责追加写日志；轮转和保留期由宿主机运维工具管理。Go 服务端 / Agent 可读取这些文件，为管理后台提供查询与封禁排查。

## 本地测试

需要 Docker、Docker Compose 和 curl。测试端口为 `127.0.0.1:18080`。

```bash
./test/run-tests.sh
```

脚本启动网关与模拟上游两个 OpenResty 容器，使用独立的固定配置发起真实 HTTP 请求，并在结束后清理容器。覆盖正常放行、攻击检测、限频边界、404 排除、封禁证据，以及已封禁请求不再累计攻击等行为。

指定镜像版本：

```bash
OPENRESTY_IMAGE=openresty/openresty:1.27.1.2-5-alpine ./test/run-tests.sh
```

详细测试方式见 [test/README.md](test/README.md)。

## 接入 OpenResty

1. 将 `conf/`、`config/`、`lua/` 和初始 `data/` 放到容器内 `/www/bxwaf/`。这是当前接入配置使用的代码路径；部署到其他目录时需同步修改配置。
2. 在 Nginx 的 `http {}` 中引入：

   ```nginx
   include /www/bxwaf/conf/waf.conf;
   ```

3. 确认数据目录可读、日志目录可写，执行配置检查后 reload：

   ```bash
   openresty -t
   openresty -s reload
   ```

容器部署时在对应容器内执行命令。1Panel 环境可使用已有的 `/www` 和 `/var/log/nginx` 目录挂载，具体宿主机路径取决于 Compose 配置。

后续升级保留现有 `data/`，避免覆盖业务规则、白名单和站点设置；规则文件需要升级时单独审核合并。

## 设计取舍

- **规则驱动**：使用 Lua / PCRE 特征匹配，规则和阈值可调整；CMS 内容编辑、合法工具请求需要按业务处理误报。
- **可用性优先**：检测链内部异常采用 fail-open，记录错误后放行。部署时应监控 `[WAF]` 错误日志，发现失效及时处理。
- **节点本地状态**：计数与封禁位于 `lua_shared_dict`，由同一 OpenResty 实例的 worker 共享，不是跨节点统一状态；完整重启后内存状态会丢失。
- **代理信任边界**：启用 Cloudflare / X-Forwarded-For 信任时，源站需要限制可信代理来源，避免客户端伪造来源 IP。不要直接沿用示例配置作为公网访问策略。
- **检测范围有界**：请求体检测受 `bodyMaxSize` 和内存可读性限制；URL、请求头与 Cookie 由各自模块处理，具体策略可在 JSON 中配置。

## 目录

```text
conf/          Nginx 接入配置
config/        引擎路径与默认设置
lua/waf/       请求检测、配置缓存、CC 与日志模块
data/          全局配置、站点覆盖和规则
test/          容器集成测试、固定配置与测试说明
```
