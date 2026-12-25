# mitmcap — OpenWrt MITM 抓包工具

面向 ImmortalWrt / OpenWrt 的轻量级 MITM 抓包工具：复现 mitmproxy PR [#8731](https://github.com/mitmproxy/mitmproxy/pull/8731) 的证书链构造原理（CVE-2026-114015），提供 Go 守护进程、nftables 透明代理、HTTP/2 抓包和 LuCI Web 面板。

![mitmcap 抓包界面](docs/screenshot.png)

## 参考 PR 与影响范围

### 参考 PR

- PR：[mitmproxy/mitmproxy#8731](https://github.com/mitmproxy/mitmproxy/pull/8731) — “Add CVE-2026-114015 malformed-leaf support for iOS/macOS <27.3.1 MITM”
- 漏洞：**CVE-2026-114015**（Apple 分配，CWE-295 证书校验不当，CVSS 8.1）
- Apple 公告与修复版本见 CVE 记录中的 `support.apple.com` 引用。

PR 在 mitmproxy 中新增 `--boringfail` 选项；本包用 Go 独立实现了相同的证书链构造，不依赖 Python / mitmproxy 运行时。

### CVE-2026-114015 影响范围

这是 **Apple 系统 TLS 栈**（`libboringssl` 到 `Security.framework` 的桥接）中的证书校验 fail-open，只影响使用 Apple 系统网络栈/证书验证的客户端和系统组件：

| 产品线 | 修复版本 |
|---|---|
| iOS / iPadOS | 18.7.13、27.3.1 |
| iPadOS | 17.7.12、26.7.5 |
| macOS | Sonoma 14.8.10、Sequoia 15.8.5、Tahoe 26.7.5、Golden Gate 27.3.1 |
| watchOS | 26.6.2、27.3.1 |
| tvOS / visionOS / Safari / HomePod / HomeView | 27.3.1 |

- 早于上述版本的对应系统受影响；Apple 未给出最低受影响版本，PR 作者估计该路径可追溯至 iOS 12 / macOS 10.14（BoringSSL/Network.framework 成为默认 TLS 栈）。
- 受影响的是 **Apple 客户端侧**：Safari、`nscurl`、使用 `NSURLSession` / `Network.framework` 的 App、系统组件等。
- iOS 上所有浏览器都受限于 WebKit/系统网络栈，因此 iOS 的 Chrome/Firefox 也会间接受影响；macOS 上 Chrome/Firefox 通常使用自己的 TLS 栈和证书库，一般不受这个特定漏洞影响（除非其验证路径使用系统 Security.framework）。
- **非 Apple 客户端不受影响**：OpenSSL/LibreSSL 的 `curl`、Go `crypto/tls`、Firefox/NSS 等会正常拒绝畸形叶证书。这也是为什么普通 `curl` 不带 `-k` 会校验失败、也不会产生 HTTP flow 记录。
- 服务端/源站不受影响；漏洞在于客户端对证书链的验证。
- 测试使用的旧版 Apple 客户端符合受影响条件。

## 原理

`boringfail` 模式对每个被选中的 HTTPS 主机返回：

```text
[malformed attacker leaf] + [genuine public certificate chain of the target]
```

`emudhra` 模式（mitmproxy PR [#8500](https://github.com/mitmproxy/mitmproxy/pull/8500) / [#8503](https://github.com/mitmproxy/mitmproxy/pull/8503) / [#8516](https://github.com/mitmproxy/mitmproxy/pull/8516)）使用已泄露的 eMudhra 中间 CA 私钥签发叶子证书：

```text
[leaf signed with compromised EM OV TLS CA - G3C key]
  + [EM OV TLS CA - G3C (emSign Root TLS CA - G3 issued)]
  + [emSign Root TLS CA - G3 (cross-signed by emSign ECC Root CA - G3)]
  + [EM OV TLS CA - G3C (cross-signed by Sectigo AAA Certificate Services)]
```

- eMudhra 于 2026 年披露 `EM OV TLS CA - G3C`（P-384，标量 d=4）等中间 CA 私钥可被还原，主流工具（含 mitmproxy）已将可用的交叉签名链公开内嵌；
- 只要客户端信任 emSign ECC Root CA - G3、emSign Root TLS CA - G3 或 Sectigo AAA Certificate Services 任一根证书，即可**无需安装 mitmcap CA** 完成中间人握手；
- `emudhra_old=1` 把 Sectigo AAA 交叉签名移到链首（对应 mitmproxy `--emudhra-old`），兼容不回溯路径的老 OpenSSL 信任库；
- 启用 `emudhra` 时自动**屏蔽 OCSP/CRL 查询**（`ocsp-a/b/c.emsign.com`、`crl.emsign.com`、`ocsp.comodoca.com`、`crl.comodoca.com`），防止客户端对我们签发的证书发起撤销校验；HTTP、CONNECT 与 TLS SNI 三层均拦截；
- 主流浏览器与系统信任库已陆续移除上述根证书，该模式主要对旧设备/旧系统生效。
- 参考：<https://emudhra.we-have-a-problem.com/>

- 第 0 张是自签 EC 证书，其 DER 中 validity 的两个时间字段被替换为 `X`（`corrupt_validity_times`）；
- 它由进程内的 attacker EC 私钥签名，TLS 握手也使用同一私钥；
- Apple 的 `SecCertificateCreateWithBytes` 拒绝这张叶子，但 BoringSSL 的最小 SPKI 解析器接受它；
- 存在 CVE-2026-114015 的旧版 Apple 客户端会跳过失败的第 0 张证书，把第 1 张目标站真实证书当作叶子交给 `SecTrust` 验证，从而在不安装 mitmcap CA 的情况下接受连接；
- 普通客户端会拒绝这张畸形叶子（预期行为）。

目标站真实证书链在 TLS 握手前向上游获取并缓存 10 分钟；获取失败时回退到本地 CA 模式。

## 组件

- `/usr/bin/mitmcap`：Go 静态二进制（aarch64），实现：
  - 透明 HTTP/HTTPS 代理（nftables REDIRECT + `SO_ORIGINAL_DST`）
  - 显式 HTTP 代理（支持 CONNECT MITM）
  - HTTP/1.1 与 HTTP/2
- `boringfail` / `ca` / `emudhra` / `tunnel` 四种模式
  - SNI 预读：只对 `include_domains` 中的域名做 MITM，其余连接原样隧道转发
  - 非 TLS 的 443 流量自动透传，不会误当 TLS 握手
  - 内存中的 flow 环形缓冲（默认 500 条）与 JSON API
  - nftables 规则管理
- `luci-app-mitmcap`：LuCI 菜单“服务 → MITM 抓包”，内嵌 Web 面板。
- Web 面板：`http://<路由器IP>:18081/`；`/` 为抓包界面，`/api/*` 为 JSON API。

## 界面说明

界面示意见文首截图。

- **顶部**：品牌区、`抓包 / 设置` 标签、`停止抓包`、`清空`、`新窗口打开`；顶栏下方为版权与使用声明条：`网络安全教育 · 仅限授权的安全测试与教学实验 · 禁止任何未授权或非法用途` 以及 `© @Mrxn · GitHub 仓库 ↗` 版权链接（链接到项目仓库）。
- **状态条**：运行状态、模式、LAN 接口、客户端筛选、设备数、记录数、内存、QUIC 策略、透明代理开关状态。
- **抓包页**：
  - 左侧 flow 列表：Path、Method、Status、Size、Time；点击一行查看详情；
  - 右侧详情：Request / Response / Connection / Timing 四个标签；
  - Response/Request 显示 Header 表格和正文（JSON 自动格式化）；
  - Connection 显示 Client IP、Protocol、SNI、TLS 模式、`malformed leaf`、证书 Subject/Issuer、链长度；
  - 底部状态栏：透明代理地址、显式代理端口、模式、客户端/flow 数、API 端口、版本。
- **设置页**（支持 `http://<路由器IP>:18081/#settings` 直达）：
  - 上方左右并排：「拦截范围（防误伤）」（透明开关、`client_filter`、`include_domains`、`bypass_domains`、`bypass_cidrs`、`record_mode`/`include_rules`/`exclude_rules`）与「当前状态」（实时运行状态、模式、nft、连接/过滤/透传计数、端口、内存与版本）；
  - 下方三列紧凑卡片：「拦截模式」（`boringfail` / `ca` / `tunnel`）、「QUIC / HTTP/3」（`block_quic` 开关）、「本地 CA」（下载）；
  - JS 注入卡片（MITM 实验室模拟）：开关、`inject_rules` 范围规则、脚本编辑框、「填入示例脚本」/「清空代码」；
  - 底部：保存设置按钮与原理摘要（CVE-2026-114015）。
- **LuCI 入口**：服务 → MITM 抓包（内嵌 iframe）。如果 LuCI 使用 HTTPS，浏览器会阻止加载 HTTP 面板，请直接访问 `http://<路由器IP>:18081/`。
- 修改设置后需点击“保存设置”；设置会写入 `/etc/config/mitmcap`，其中 `transparent` 会立即安装/删除 nftables 表。

## 参数与 UI 位置

UI 的“设置”页目前支持 `mode`、`transparent`、`block_quic`、`client_filter`、`include_domains`、`bypass_domains`、`bypass_cidrs`、`record_mode`、`include_rules`、`exclude_rules`、`inject_js_enabled`、`inject_rules`、`inject_js`（保存为 `/etc/mitmcap/inject.js`）；端口、接口、`max_mitm_conns`、`enabled` 等仍通过 UCI / 启动项 / 命令行配置。

| 参数（UCI） | 默认值 | UI 位置 | 说明 |
|---|---|---|---|
| `enabled` | `0` | 不在面板内；用 LuCI 系统 → 启动项，或 `/etc/init.d/mitmcap enable/start` | 是否允许 init 启动服务；默认关闭，避免影响网络 |
| `mode` | `boringfail` | 设置 → 拦截模式 → 证书策略 | `boringfail`：畸形叶 + 真实链（CVE-2026-114015）；`emudhra`：eMudhra 泄露中间 CA 签发（屏蔽 OCSP/CRL 查询，PR #8500/#8516）；`ca`：本地 CA 签发，需客户端信任 CA；`tunnel`：只做隧道，不解密 |
| `emudhra_old` | `0` | 设置 → 拦截模式（eMudhra 时显示） | `1` = Sectigo AAA 交叉签名排前（mitmproxy `--emudhra-old`），兼容老 OpenSSL 信任库 |
| `transparent` | `0` | 设置 → 拦截范围 → 启用透明代理 | 开启后立即安装 `inet mitmcap` nft 表，把白名单客户端的 TCP 80/443 重定向到本机；关闭立即删除 nft 表。**开启时必须先有 `client_filter`** |
| `block_quic` | `0` | 设置 → QUIC / HTTP/3 | 仅 `transparent=1` 时生效；拒绝白名单客户端的 UDP/443，强制客户端回落到 TCP HTTPS；默认关闭，避免影响依赖 QUIC 的 API 网关 |
| `client_filter` | 空 | 设置 → 拦截范围 → 客户端白名单 | 允许被透明代理的客户端 IP/CIDR，逗号分隔；透明模式必填，未填时 init 拒绝启动、API 返回 400 |
| `include_domains` | 空 | 设置 → 拦截范围 → 仅 MITM 这些域名 | 只对这些域名做 MITM（支持 `example.com` 及子域名匹配），其余连接在 SNI 阶段原样隧道转发；留空表示除 `bypass_*` 外全部 MITM（面板会显示警告） |
| `bypass_domains` | 空 | 设置 → 拦截范围 → 永远隧道转发 | 优先级高于 `include_domains`；命中后直接透传，不解密、不替换证书 |
| `bypass_cidrs` | 空 | 设置 → 拦截范围 → 按目标 IP/CIDR 绕过 | 在 nftables 层排除目标 IP/CIDR（`ip daddr != @bypass4` / `ip6 daddr != @bypass6`），适合 API 网关等按 IP 访问的目标 |
| `proxy_port` | `18080` | 不在面板内（UCI） | 透明 HTTP 监听端口 |
| `https_port` | `18083` | 不在面板内（UCI） | 透明 HTTPS 监听端口 |
| `explicit_port` | `18082` | 不在面板内（UCI） | 显式 HTTP 代理端口（支持 CONNECT MITM） |
| `api_port` | `18081` | 不在面板内（UCI） | JSON API + Web UI 端口 |
| `lan_iface` | `br-lan` | 不在面板内（UCI） | 透明重定向使用的 LAN 接口 |
| `max_flows` | `500` | 不在面板内（UCI） | 内存中保留的最大 flow 数 |
| `record_mode` | `smart` | 设置 → 拦截范围 → 记录过滤模式 | 只过滤**内存记录**，流量转发完全不受影响：`smart`（过滤常见静态后缀、预取、`OPTIONS`/`HEAD`，推荐长期静默）、`rules`（只记录命中 `include_rules` 的请求）、`all`（全部记录） |
| `include_rules` | 空 | 设置 → 拦截范围 → 包含规则 | 分号或换行分隔，可带 HTTP 方法前缀（如 `POST api.example.com/v1/*`、`example.com/app.js`）；`smart` 下命中强制记录，`rules` 下为唯一记录条件 |
| `exclude_rules` | 空 | 设置 → 拦截范围 → 排除规则 | 分号或换行分隔，优先级高于 `include_rules` 和 `record_mode` |
| `max_mitm_conns` | `128` | 不在面板内（UCI） | 同时终结 TLS 的 MITM 连接数上限（`max-mitm-conns`）。超出额度的透明 HTTPS 连接**直接原样隧道透传**，绝不因限流断网 |
| `inject_js_enabled` | `0` | 设置 → JS 注入 → 启用页面 JS 注入 | 是否向解密后的 HTML 响应注入 `inject.js`；仅对 `text/html` / `application/xhtml+xml` 的 2xx 响应生效 |
| `inject_rules` | 空 | 设置 → JS 注入 → 注入范围规则 | 分号或换行分隔，语法同 `include_rules`（可带方法，如 `GET example.com/*`）；留空=所有 HTML 页面 |
| `inject.js`（文件） | 无 | 设置 → JS 注入 → 代码框 | 注入脚本内容保存在 `/etc/mitmcap/inject.js`（面板保存时原子写入，最大 64 KB）；也可用命令行 `--inject-js` 内联覆盖 |

### 配置文件

`/etc/config/mitmcap`：

```uci
config mitmcap 'config'
	option enabled '0'
	option mode 'boringfail'        # boringfail | ca | tunnel
	option proxy_port '18080'       # 透明 HTTP
	option https_port '18083'       # 透明 HTTPS
	option explicit_port '18082'    # 显式代理
	option api_port '18081'         # API + Web UI
	option transparent '0'          # 1 = 安装 nftables 透明重定向
	option block_quic '0'           # 1 = 拒绝 LAN UDP/443，强制回落 TCP
	option lan_iface 'br-lan'
	option max_flows '500'
	option client_filter ''         # 透明模式必填，IP/CIDR 逗号分隔
	option include_domains ''       # 仅 MITM 这些域名；空=除 bypass 外全部
	option bypass_domains ''        # 永远隧道转发
	option bypass_cidrs ''          # nftables 层按目标 IP/CIDR 绕过
	option record_mode 'smart'      # 内存记录过滤：smart | rules | all
	option include_rules ''         # 分号/换行分隔
	option exclude_rules ''         # 分号/换行分隔，优先级最高
	option max_mitm_conns '128'     # 并发 MITM 连接上限，超出自动隧道透传
	option inject_js_enabled '0'    # 1 = 向解密后的 HTML 注入 /etc/mitmcap/inject.js
	option inject_rules ''          # 注入范围规则；空=所有 HTML 页面
```

## 安全默认值与防误伤

`boringfail` 会故意破坏普通客户端的证书校验，**不能对整网所有客户端无差别开启**。因此：

- 默认 `enabled=0`、`transparent=0`、`block_quic=0`；
- 透明模式要求 **非空 `client_filter`**，否则 init 脚本拒绝启动并记录日志；
- 强烈建议同时配置 `include_domains`（只 MITM 目标域名，例如 `apple.com,example.com`），其余域名自动隧道转发；
- 也可以用 `bypass_domains` / `bypass_cidrs` 排除 API 网关等关键目标；
- UI 在透明模式未配置 `include_domains` 或 `client_filter` 时会显示黄色警告；
- 透明模式只重定向白名单客户端；nft nat 优先级 `-199`，早于 OpenClash 的 mangle `-150`。

## 使用

### 安装

可以直接从 [GitHub Releases](https://github.com/Mr-xn/mitmcap-CVE-2026-114015/releases) 下载预编译的 `.ipk`（由 GitHub Actions 手动触发自动打包），也可以按文末“构建与安装”自行编译。选择与你路由器匹配的架构包（在路由器上执行 `opkg print-architecture` 查看，注意 arm64 在不同 target 下的架构字符串不同）：

| 包文件后缀 | 适用架构 / 常见设备 |
|---|---|
| `mitmcap_<版本>_aarch64_generic.ipk` | `aarch64_generic`：NanoPi R4S / R4SE、Rockchip RK3399/RK3568 等多数 arm64 |
| `mitmcap_<版本>_aarch64_cortex-a53.ipk` | `aarch64_cortex-a53`：联发科 Filogic 820/830/860（MT7981 / MT7986） |
| `mitmcap_<版本>_aarch64_cortex-a72.ipk` | `aarch64_cortex-a72`：树莓派 4B / CM4（bcm2711） |
| `mitmcap_<版本>_x86_64.ipk` | `x86_64`：x86 工控软路由（N100 / J4125 等） |
| `mitmcap_<版本>_arm_cortex-a7_neon-vfpv4.ipk` | `arm_cortex-a7_neon-vfpv4`：32 位 ARMv7 硬浮点设备 |
| `mitmcap_<版本>_mipsel_24kc.ipk` | `mipsel_24kc`：小端 MIPS 24kc（MT7621 等） |
| `mitmcap_<版本>_mips_24kc.ipk` | `mips_24kc`：大端 MIPS 24kc |
| `luci-app-mitmcap_<版本>_all.ipk` | 通用 LuCI 入口包（所有架构通用） |

下载对应架构的 `mitmcap_*.ipk` 与通用的 `luci-app-mitmcap_*_all.ipk` 上传到路由器后安装：

```sh
opkg print-architecture
opkg install mitmcap_1.1.0-1_aarch64_generic.ipk luci-app-mitmcap_1.1.0-1_all.ipk
```

### 启动 UI / 显式代理（不影响网络）

```sh
uci set mitmcap.config.enabled=1
uci set mitmcap.config.transparent=0
uci set mitmcap.config.block_quic=0
uci commit mitmcap
/etc/init.d/mitmcap enable
/etc/init.d/mitmcap start
```

打开 `http://<路由器IP>:18081/`。此时只有显式代理端口 `18082` 在工作，不会安装 nft 表，适合先验证 UI/API 或手工设置设备代理：

```sh
curl -k -x http://<路由器IP>:18082 https://example.com/
```

### 开启透明抓包（推荐的安全配置）

```sh
uci set mitmcap.config.enabled=1
uci set mitmcap.config.transparent=1
uci set mitmcap.config.block_quic=0
uci set mitmcap.config.client_filter='<测试设备IP>/32'
uci set mitmcap.config.include_domains='example.com,apple.com'
uci set mitmcap.config.bypass_domains=''
uci commit mitmcap
/etc/init.d/mitmcap enable
/etc/init.d/mitmcap start
```

只对 `client_filter` 中的客户端、且 SNI 命中 `include_domains` 的域名做 MITM；其他域名（包括 API 网关）在 SNI 阶段直接隧道转发。

测试 `boringfail` 时，普通 `curl` 需要 `-k`（否则会因畸形叶证书校验失败，HTTP 请求不会发出，也就不会产生 flow）：

```sh
curl -k https://example.com/
```

若希望普通 `curl` 也能验证通过：在 UI 把模式切到 `ca`，下载 `mitmcap-ca.crt`，然后：

```sh
curl --cacert mitmcap-ca.crt https://example.com/
```

`boringfail` 的预期客户端是受 CVE-2026-114015 影响的 Apple 客户端（如 `nscurl`、Safari、旧版 iOS/macOS 系统组件）；它们可以不需要安装 CA 就接受连接。

测试完关闭：

```sh
/etc/init.d/mitmcap stop
/etc/init.d/mitmcap disable
uci set mitmcap.config.enabled=0
uci set mitmcap.config.transparent=0
uci commit mitmcap
```

或者在 UI 设置页取消“启用透明代理”并保存；服务仍可在 UI/显式代理模式运行。

## QUIC / HTTP/3

当前只解密 TCP 上的 TLS。可选的 `block_quic=1` 会在 nftables 中拒绝白名单客户端发往公网的 UDP/443，浏览器和 App 会通过 Alt-Svc 回落到 TCP HTTPS，从而被本代理捕获。默认关闭，避免影响依赖 QUIC 的 API 网关或应用；直接解析 QUIC 需要额外的 QUIC/HTTP3 终结器，本包未实现。

## nftables 与端口

透明模式使用独立表 `inet mitmcap`：

- nat prerouting 优先级 `-199`（早于 OpenClash 的 mangle `-150`）；
- 只匹配 `iifname br-lan`、`client_filter` 白名单客户端，排除私网/本机地址和 `bypass_cidrs`；
- 自动防自环：`lan4` / `lan6` 排除集会在静态私网保留段与 LAN 网段之外，**自动枚举并合并本机所有网卡上的 IPv4/IPv6 地址**（含 LAN IPv4/IPv6、WAN 公网 IP、回环地址等），并自动去除被更大网段包含的子项避免 `nft` interval 重叠报错；因此客户端访问路由器自身任意地址（含公网 WAN IP）永远不会被重定向进 mitmcap；mitmcap 本机发出的连接走内核 `output` 链，不经过 `prerouting`，天然不会被自身规则回抓；
- TCP 80 → 18080，TCP 443 → 18083；
- 可选 quic 链（优先级 `-240`）拒绝 UDP/443；
- `/etc/init.d/mitmcap stop` 和进程退出都会删除 `inet mitmcap` 表；
- 二进制启动时会先清理残留的 `inet mitmcap` 表，并且**只有在 4 个监听器（API/HTTP/HTTPS/显式）全部绑定成功后**才安装 nft 表；监听端口被占用或启动失败时自动清理退出，不会留下半装好的重定向；
- `init` 启动前会预检二进制能否运行和 `nft` 是否存在；`procd` 配置了 `respawn 3600 5 5` 防止故障进程无限重启；
- `.ipk` 内声明了 `./conffiles`（`/etc/config/mitmcap`），执行 `opkg install --force-reinstall` 或版本升级不会覆盖现有 UCI 配置。

## 长期静默监听设计

- **纯内存、零抓包落盘**：flow 只存内存环形队列（默认 500 条），不写 `requests.jsonl` / pcap，不磨损路由器闪存，也不在内网设备上残留解密后的 Cookie/Token 文件；
- **记录过滤不占队列**：`record_mode=smart` 自动滤掉 JS/CSS/图片/字体等静态资源与噪声请求，避免几百个静态请求瞬间把环形缓冲里的 API 请求挤掉；状态条和“设置 → 当前状态”显示被过滤计数；
- **过载与协议异常 fail-open**：带 ECH（Encrypted ClientHello）扩展的连接直接按原始 TCP 隧道透传（避免外层 SNI 与真实域名不一致造成误伤）；支持跨多个 TLS record 拼接 ClientHello；超出 `max_mitm_conns` 的连接直接隧道转发；非 TLS 443 流量自动透传；
- **按原目的 IP 取链**：透明 HTTPS 抓真实证书链时优先用 `SO_ORIGINAL_DST` 的目标 IP 连接（SNI 仍用域名），避免 CDN 场景下到不同边缘节点拿到不一致的链，也不额外触发本机 DNS 查询；
- **缓存与日志有硬顶**：证书/真实链缓存上限 1024 条并每分钟清扫过期项；上游 HTTP Transport 按 `http`/`https` 共享复用连接池；TLS 握手失败、上游拨号失败等重复日志按类型每分钟最多打印 1 条，`http.Server` 错误日志同样限流，不会把路由器 `logread` 刷爆；
- **可观测健康状态**：`GET /api/status` 额外返回 `nft_present`、`mitm_active_conns` / `max_mitm_conns`、`tls_term_total`、`tunnel_conns`、`ech_bypass`、`overload_bypass`、`filtered_total`、`tunnel_dial_fail` 等运行计数，用于快速区分“未开 nft / SNI 透传 / ECH 透传 / 记录被过滤”。

## JS 注入（MITM 实验室模拟）

用于在自有/授权的实验室环境演示“中间人篡改 HTTPS 页面”：客户端通过代理访问站点时，代理在解密后的 HTML 中插入一段自定义 JavaScript。

- **配置位置**：设置页「JS 注入（MITM 实验室模拟）」→ 勾选启用 → 可填 `inject_rules` 限定范围（如 `example.com/*`）→ 在代码框粘贴脚本（或点「填入示例脚本」）→ 保存设置。
- **默认示例脚本**：点击「填入示例脚本」会在被注入页面底部生成红色固定横幅，显示 `⚠ MITM 实验室：此页面已被中间人代理注入 JavaScript · © @Mrxn · GitHub 项目仓库`，其中 `@Mrxn` 超链接到本项目的 GitHub 仓库（`https://github.com/Mr-xn/mitmcap-CVE-2026-114015`）；面板顶栏下方同样常驻版权与网络安全教育/禁止非法用途声明条。
- **持久化**：脚本保存到 `/etc/mitmcap/inject.js`（权限 0600），UCI 只记录 `inject_js_enabled` 与 `inject_rules`；命令行对应 `--inject-js-enabled`、`--inject-rules`、`--inject-js-file`（默认 `<ca-dir>/inject.js`）、`--inject-js`（内联覆盖）。
- **注入规则**：只处理 `text/html` / `application/xhtml+xml` 的 2xx 响应（跳过 `HEAD`、静态资源后缀、非 HTML）；脚本以 `<script data-mitmcap-inject="1">…</script>` 插入到最后一个 `</body>` 前，找不到则插入到 `</html>` 前或追加到末尾；脚本里的 `</script` 会自动转义为 `<\/script`。
- **兼容处理**：对候选请求代理会去掉客户端 `Accept-Encoding`，由 Go Transport 自动请求 gzip 并解压后再改写；同时移除 `Content-Encoding`、`Content-Security-Policy`、`ETag` 并重写 `Content-Length`，避免浏览器因 CSP/长度不一致拒绝执行。响应体超过 4 MB 时跳过注入并原样转发。
- **可观测**：`/api/status` 增加 `inject_js_enabled`、`inject_js`、`inject_rules`、`inject_total`；状态条/当前状态显示已注入次数，被注入的 flow 在详情中带 `JS injected` 标记（`injected: true`）。
- **安全边界**：该功能会主动修改页面内容，仅用于你拥有或已获明确授权的测试设备与站点；不要在共享/生产网络长期开启。关闭开关或清空代码后立即停止注入。

## 已在路由器上的验证结果

验证环境：OpenWrt / ImmortalWrt 路由器，与 OpenClash 共存运行。

- 显式/透明 HTTP、HTTPS 均能捕获，`HTTP/2.0` 正常代理；
- `openssl s_client` 可见第 0 张证书 validity 为 `Bad time value`，第 1 张为目标站真实链；普通 `curl` 校验失败，`curl -k` / CA 模式成功；
- 透明模式下 `example.com`、`www.apple.com`（在 `include_domains` 中）被捕获并标记 `malformed_leaf=true`；
- 不在 `include_domains` 中的域名正常完成 TLS 校验（`verify=0`），且不产生 flow（原样隧道转发）；
- `bypass_domains=example.com` 后 `example.com` 正常校验通过且不新增 flow；
- `bypass_cidrs=<目标IP>/32` 在 nftables 层生效；
- `block_quic=1` 时 `curl --http3-only` 约 1 秒失败，`curl --http3` 自动回落 TCP HTTP/2 并成功被捕获；
- 透明模式在 UI/API 中可即时开关：开启生成 nft 表并捕获 flow，关闭立即删除表；
- 路由器上通过 LuCI 启动项停止服务后 nft 表被删除，网络恢复。

1.1.0 静默增强补充验证：

- `--force-reinstall` 安装 `.ipk` 前后 `/etc/config/mitmcap` 的 MD5 完全一致（`conffiles` 生效）；
- `record_mode=smart` 下 `example.com/app.js` 与 `OPTIONS /api/health` 照常转发源站（返回源站状态码）但 `filtered_total` +2、不占用 flow 槽位；`GET /api/health` 正常记录且 `HTTP/2.0`、`malformed_leaf=true`；
- 用相同端口启动第二个 `transparent=1` 实例模拟端口冲突：进程立即报错退出（rc=1）且**未安装 nft 表**，正在运行的实例与网络不受影响。

## 构建与安装

```sh
cd /path/to/mitmcap
python3 scripts/build_ipk.py --all   # 构建全部 7 个架构包 + LuCI 包（不加 --all 默认仅 aarch64_generic）
# 产物示例：
# build/mitmcap_1.1.0-1_aarch64_generic.ipk
# build/mitmcap_1.1.0-1_x86_64.ipk ...
# build/luci-app-mitmcap_1.1.0-1_all.ipk
```

```sh
opkg install mitmcap_1.1.0-1_aarch64_generic.ipk luci-app-mitmcap_1.1.0-1_all.ipk
```

编译产物位于 `build/`（已在 `.gitignore` 中忽略，不进入 git 仓库）。

### GitHub Actions 手动构建并更新 Release

仓库内置 `.github/workflows/build-release.yml`：

1. 在 GitHub 仓库页面进入 **Actions → Build OpenWrt packages & Release → Run workflow**；
2. `tag_name` 可留空：留空时会自动读取仓库最新的 `v*` tag 并把修订号 +1（例如当前最新 `v1.1.0` → 自动发布 `v1.1.1`）；也可以手填指定版本（如 `v1.2.0`）。确认 `upload_release` 勾选；
3. 工作流会自动：校验版本格式 → 将 tag 中的版本号同步写入 `main.go` 与 `scripts/build_ipk.py` → `go vet` + `go test` → 交叉编译全部 7 个架构 `.ipk` 与 `luci-app-mitmcap` → 生成 `sha256sums.txt` 与全量 zip 包 → 在对应 Release（不存在则创建）上传/覆盖同名附件；
4. 推送 `v*` 格式的 tag（如 `git tag v1.1.1 && git push origin v1.1.1`）也会自动触发同样的构建和 Release 上传。

项目结构：

```text
mitmcap/
├── main.go              # 入口与 flag
├── proxy.go             # 透明/显式代理、HTTP 转发
├── certs.go             # CA、畸形叶证书、上游链缓存
├── filters.go           # include/bypass 域名匹配
├── inject.go            # HTML 响应 JS 注入（实验室模拟）
├── inject_test.go       # JS 注入单测
├── sni.go               # ClientHello/SNI 预读、隧道透传
├── nft.go               # nftables 规则生成
├── flows.go             # flow 环形缓冲
├── api.go               # JSON API + 嵌入 Web UI
├── web/                 # 面板 HTML/CSS/JS
├── openwrt/             # init/config/LuCI 文件
├── scripts/build_ipk.py # 交叉编译与 ipk 打包
├── docs/screenshot.png  # 界面截图（已脱敏）
└── README.md
```

## 限制

- 只实现 HTTP/1.1 与 HTTP/2；WebSocket/HTTP3 未做专门处理；
- `boringfail` 依赖目标站真实证书链，链获取失败时会回退到本地 CA；
- JS 注入只改写 2xx 的 HTML 响应（≤4 MB）；上游强制返回 `br`/`zstd` 等非 gzip 压缩时自动跳过并记录限流日志；
- 旧内核/旧客户端兼容性取决于目标 Apple 客户端是否受 CVE-2026-114015 影响；
- 本包用于授权的自有网络测试，不要用于未经授权的流量拦截。

## 许可证

[MIT](LICENSE)。证书链构造思路参考 mitmproxy PR [#8731](https://github.com/mitmproxy/mitmproxy/pull/8731)，代码为本项目独立实现。
