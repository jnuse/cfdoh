# cfdoh

Self-hosted DoH resolver with Cloudflare IP optimization and ECH injection,
plus a client daemon that pins your domains to source-filtered verified
addresses and can push them to a remote cfdoh. Go 复刻 [edge-smart-doh](refer/edge-smart-doh) 的行为基线, 单静态二进制, 无外部运行时依赖.

- **cfdoh** (服务端): RFC 8484 DoH 端点, 应答缓存与预取, Cloudflare 优选池改写, ECH 注入, h3 门控, 运营商/专属/自学习多层池, 规则引擎, admin API.
- **cfhost** (客户端): 按 IPv4/IPv6 分别从 file/pool/domains/list 来源筛选 IP → 按调度写入 hosts 标记区块和/或推送到远程 cfdoh; Windows 原生服务.

## 快速开始 (compose 部署)

```bash
cp deploy/env.example deploy/.env
# 编辑 deploy/.env: 按需开启 CF_REWRITE_ENABLED / ADMIN_TOKEN / ECH_ENABLED ...
docker compose -f deploy/compose.yml up -d
curl http://127.0.0.1:8787/health        # {"ok":true}
```

浏览器/系统 DoH 指向 `https://<你的域名>/dns-query` (前置 nginx/caddy 终止 TLS, 样例见 `deploy/nginx.sample.conf`; 直连 TLS 模式配 `TLS_CERT_FILE`/`TLS_KEY_FILE`).

真实上游冒烟 (起服务 + `/health`, `/dns-query` GET/POST, `/explain`, 快照与重启恢复):

```bash
python3 -m unittest discover -s test/live -v   # 外网经代理时: E2E_HTTPS_PROXY=http://host:port
```

发布前人工清单见 `test/live/MANUAL.md`.

## 快速开始 (cfhost 安装, Windows)

1. 下载 `cfhost_<ver>_windows_amd64.zip`, 解压得到 `cfhost.exe` 与 `config.json`, 以管理员运行:

```powershell
cfhost install      # 安装原生服务 (自启)
cfhost start
cfhost status       # 当前在用地址 / 上轮摘要 / 下次执行时间
cfhost reload       # 重载 config.json (不立即执行, 按新调度重算下次)
cfhost push         # 按配置立即拉取筛选并推送到远程 cfdoh (不写 hosts)
```

2. 配置文件 `config.json` 与 cfhost.exe 同目录 (状态/锁/日志/快照也在该目录):

```json
{
  "schedule": { "mode": "interval", "interval_min": 60 },
  "ipv4": {
    "sources": [
      { "type": "pool", "url": "https://cfhub.1molchuan.top/api/v1/pools", "isp": "national", "limit": 4 },
      { "type": "file", "path": "ips-v4.txt", "limit": 2 }
    ]
  },
  "ipv6": { "sources": [] },
  "hosts": { "enabled": true, "domains": ["doh.example.com"] },
  "push": {
    "enabled": false,
    "url": "https://your-cfdoh/admin/preferred",
    "token": "...",
    "source": "cfhost",
    "ttl": 86400,
    "isps": ["national"]
  }
}
```

- 来源类型: `file` (相对 config.json 目录的 IP 列表文件), `pool` (cfhub 池 API), `domains` (系统解析器查询 A/AAAA), `list` (配置内 IP 数组); 每项必填 `limit`, 取该来源当前地址族前 `limit` 个公网单播地址, 跨来源首见去重保序.
- 调度 `mode`: `interval` 配 `interval_min` (1–1440); `times` 配 `times: ["08:00", "20:00"]` 每日固定时间点执行.
- `hosts.enabled` 控制写入 hosts; 只维护 `# BEGIN cfhost` .. `# END cfhost` 区块, 区块外字节保留; 写前快照到 `hosts.snapshot`(.1), 列表未变化不重写; hosts 路径固定系统 hosts 路径.
- `push.enabled` 控制推送到远程 cfdoh; `push.isps` 中每个名字映射到 `isp:<name>` scope, 每个 scope 一次 POST; 调度轮和 `cfhost push` 共用同一筛选结果; `push.enabled=false` 时手动 `push` 报错非零退出.
- 两族合计 0 个 IP 时本轮不写 hosts、不推送; 单族有 IP 则只处理有地址的族.
- 安全软件若拦截 hosts 修改需放行 cfhost; 本机代理客户端若分流 DoH 域名需与 hosts 钉住共存, 注意关闭代理对该域名的远程解析.

Linux 客户端用 `deploy/cfhost.service`.

## 服务端运维

- 全部行为经环境变量调节, 参考 `deploy/env.example` 与启动日志的脱敏摘要; 零配置即可运行 (默认 cloudflare/google/quad9 上游).
- `GET /health` 存活检查; `GET /probe` 回显客户端 IP 与版本; `GET /explain?name=<域名>` 输出池选择/改写/ECH 注入逐步决策链.
- admin: `POST/GET /admin/preferred|site|github|h3|selfcheck|health`, Bearer `ADMIN_TOKEN` 全权 / `HUB_TOKEN` 仅运营商池 (未配置 `ADMIN_TOKEN` 时整组 404).
- 重启不丢状态: 配置 `CACHE_PERSIST_PATH` 后, 缓存与 pool/h3/ech 探针态定期与退出时快照, 启动回读.
- systemd 单元: `deploy/cfdoh.service`.

## 构建

```bash
go build ./... && go vet ./... && go test ./...
go build -trimpath -ldflags "-s -w -X github.com/jnuse/cfdoh/internal/httpapi.Version=$(git describe --tags)" -o cfdoh ./cmd/cfdoh
GOOS=windows go build -ldflags "-X main.version=$(git describe --tags)" -o cfhost.exe ./cmd/cfhost
docker build -t cfdoh:dev .
```

发布: 推送 `vX.Y.Z` tag 触发 release workflow — 服务端 linux/amd64+arm64, 客户端 windows/amd64+linux/amd64, SHA256SUMS 与 GHCR 镜像.

## 仓库布局

- `internal/wire` DNS 编解码 (防御性解析), `internal/cache|ecs|rules|upstream` 解析基础
- `internal/pool|cfrange|isp|h3|ech|hubfeed` 优选与 ECH 能力层
- `internal/rewrite|resolver|httpapi` 改写链与服务端汇合; `cmd/cfdoh` 入口
- `internal/cfhost`, `cmd/cfhost` 客户端
- 行为契约与模块划分见 `.trellis/spec/`

## 许可证

参考实现为 AGPL-3.0; 本项目作为网络服务提供时保持源码公开, 许可证与之兼容.
