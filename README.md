# Ferry

作者：[lemonc7](https://github.com/lemonc7/ferry)。

面向 NAS 管理员的 fnOS 原生应用。管理页走飞牛统一网关，站点走独立的 HTTPS 入口，按域名将请求转发到 NAS 或局域网内的 Web 服务。使用 Rust、Axum、rustls 和 Topcoat 服务端渲染；不提供静态站点托管、独立登录、DDNS 或证书签发。

```text
管理：飞牛桌面 → fnOS 统一网关 → 本地 Unix Socket → 管理员配置规则
站点：https://jellyfin.example.com/ → HTTPS 反代入口 → http://192.168.1.20:8096/
```

## 安装与启用

1. 在飞牛系统中配置 DDNS，并申请一张泛域名证书，例如 `*.example.com`。
2. 在 x86-64 飞牛的应用中心手动安装 `.fpk`。安装向导填写证书记录名称（例如 `*.example.com`）和统一 HTTPS 端口（默认 `443`）；安装脚本校验证书并配置 Ferry 用户的只读 ACL。从桌面打开「Ferry」管理反代规则，无需配置管理端口。后续更换证书或端口，从飞牛应用中心的「应用设置」修改，运行中的 Ferry 会在保存后重启；停用中的应用保持停用。
3. 将公网端口原样转发到 NAS 的相同端口。统一端口使用 `443` 时，同时转发 `80` 和 `443`；使用 `9443` 等自定义端口时，只需转发该端口。域名应解析到这个入口；Ferry 不修改飞牛系统端口，被占用的端口需先由管理员释放。
4. 点击「新建服务」添加 `a.example.com → http://192.168.1.10:222`、`b.example.com → http://192.168.1.20:333`。点击服务名编辑或删除，列表开关直接启停。所有域名共用所选证书和入口端口；后端服务可以使用不同端口。站点登录由后端服务负责。

### HTTP 自动跳转到 HTTPS

HTTP 跳转始终开启，无需选择模式。

| 统一反代端口 | 程序监听 | 访问效果 |
| --- | --- | --- |
| `443` | HTTPS `443`，HTTP `80` | `http://a.example.com/path?q=1` → `https://a.example.com/path?q=1` |
| 自定义端口，如 `9443` | 同一个端口接收 HTTP 和 HTTPS | `http://a.example.com:9443/path?q=1` → `https://a.example.com:9443/path?q=1` |

跳转目标统一使用设置的反代端口，省略默认的 `:443`，保留路径、查询和原有编码。它不取决于后端端口、请求 Host 中的端口或 `X-Forwarded-*` 头。`80` 不能作为统一 HTTPS 端口，请选择 `443` 或其他空闲端口。

只对已启用规则的域名跳转 `GET` / `HEAD` 请求，返回 `307`；其他方法返回 `405`，明文请求不会转发到后端。标准模式必须同时成功绑定 `80` 和 `443`；任一所需端口绑定失败，业务入口整体不启动，管理页显示错误。

应用固定监听 IPv4 所有网卡（`0.0.0.0`）。当前不提供多证书、手动 PEM、独立内外端口或跳转开关设置。

### 系统证书和权限

HTTPS 设置保存在应用数据目录 `$TRIM_PKGVAR/https.json`，只有两个字段：

```json
{
  "port": 443,
  "certificate": "*.example.com"
}
```

选择的是飞牛证书记录名称，实际 TLS 握手按证书 SAN 校验业务域名。`*.example.com` 通常覆盖 `a.example.com`、`b.example.com`，不覆盖 `a.b.example.com`；根域名需要证书中另有对应 SAN。

系统证书适配只读已知的私有索引 `/usr/trim/etc/network_cert_all.conf`，仅接受证书目录 `/usr/trim/var/trim_connect/ssls` 内的证书及私钥路径，优先使用完整链。**这不是飞牛公开 API**，路径、字段和读取权限需要在目标 fnOS 版本验证。只读取选中的证书内容，不复制私钥，也不签发或续期证书；生命周期脚本通过 ACL 管理本应用的读取授权。启动时加载证书，运行中每 5 分钟重新查询选中的记录，支持系统续签更换路径；仅在证书或私钥内容变化时重建 TLS 配置。无效更新会保留上次成功加载的证书，相同错误不重复刷日志。

启动控制脚本按[飞牛应用权限文档](https://developer.fnnas.com/docs/core-concepts/privilege/index.md)使用 root 生命周期上下文，但在执行应用服务前，通过 `setpriv` 切换到专用包用户，限制为 `NET_BIND_SERVICE` 能力并禁止获取新权限，以支持 `80/443`。可执行文件打包在受保护的 `/var/apps/ferry/cmd/ferry`，root 授权入口检查程序及所有父目录由 root 所有、没有组或其他用户写权限；网关 Socket 仍放在可写的 `TRIM_APPDEST`。Web 服务使用专用包用户，不加入 `www-data`：在已检查的 NAS 上，该组同时拥有证书写权限和多个系统服务 Socket 的访问权限。目标系统需要提供 util-linux 的 `setpriv`。

安装、配置和启动阶段使用 root 生命周期上下文执行一次性证书准备，服务仍以普通用户运行。脚本通过 `TRIM_USERNAME` 解析应用 UID，使用 `getfacl` / `setfacl` 只为该用户添加证书链、私钥的读取权限，以及所选域名目录的读取、遍历权限；父目录和系统索引只按需添加最小访问权限。不修改证书属主，不加入共享系统组，也不启动常驻特权进程。HTTPS 配置原子写入后归应用用户所有，应用可以正常读取。

证书名称在安装和配置向导中填写，由脚本在系统索引中验证，不接受任意文件路径。无效证书或端口在配置提交时返回失败；新的授权和配置保存成功后，撤销其他证书域名下属于 Ferry UID 的访问及默认 ACL。ACL mask 若会使其他用户原本受限的权限生效，准备操作会报错并要求管理员检查，避免自动扩大其他授权。

所选域名目录与当前版本目录配置默认 ACL，使在其下新建的续期目录和文件继承读取授权。新建默认 ACL 时，不把公开目录的“其他用户可读”位复制给未来私钥文件，只保留原有遍历位；已有默认 ACL 的其他授权保持不变。飞牛若移动文件、替换整个域名目录或重新设置权限，继承可能失效；每次启动会重新检查并补齐当前证书授权，运行中的加载失败继续保留上次可用证书，需要重启恢复授权。此行为需在目标 fnOS 版本上验证。升级保留配置，下一次启动执行同样的授权检查。

规则通过提交版本避免管理页互相覆盖；HTTPS 配置仅由飞牛生命周期流程写入。配置通过同目录临时文件和原子替换保存。应用网页只保留服务规则，不提供证书或端口设置接口。

HTTPS 配置无效、证书无法读取或端口被占用时，只关闭网站入口；飞牛管理页仍可打开，并显示原因，运行日志也会记录。修正配置后重启应用；已启动的监听器会自动重读同一来源的续期证书。规则文件损坏时也只关闭业务入口，管理页保留报错和恢复提示，不覆盖原文件。

## 转发与权限

- 只匹配已启用的精确域名，拒绝 SNI 与 HTTP `Host` 不一致的请求。保留路径和查询，不加前缀；上游填 HTTP(S) 源地址，不带路径、查询或凭据。
- 支持 HTTP/1.1、WebSocket、SSE 和流式响应；HTTPS 上游验证系统信任链。转发源站登录需要的 Cookie 和 Authorization，剥离客户端伪造的飞牛身份头，并设置转发头。不代理 CONNECT，不重写响应中的绝对地址或 Cookie 域名。
- **管理入口仅飞牛管理员可访问**。飞牛统一网关负责会话校验，应用再检查管理员身份；私有 `0600` Socket 验证 Unix 对端 UID。UID `0` 是现有部署假设，不是官方稳定契约，需在目标 fnOS 版本验证。数据入口不复用飞牛登录，未经验证的外部访客能访问所启用的站点；不要转发没有适当认证的内网管理服务。站点和飞牛管理页使用不同主机名；管理会话 Cookie 不要设置为两个主机共享的父域。只转发信任的上游。
- 规则、PID、日志和锁保存在 `$TRIM_PKGVAR`，不使用 `@appshare`。规则只有 `name`、`host`、`upstream`、`enabled`。

## 日志

应用日志统一追加到 `$TRIM_PKGVAR/ferry.log`，通常对应 `/vol<n>/@appdata/ferry/ferry.log`。该文件包含各级别日志，文件名不限定日志级别。沿用启动脚本的输出重定向；应用重启不会清空日志。

每条应用事件带 UTC 时间（末尾 `Z`）和级别，使用 `tracing` / `tracing-subscriber`，关闭终端颜色码。默认 `INFO`，记录启动停止、规则保存、证书更新、上游连接及运行异常。普通请求不逐条记录，也不记录 Cookie、Authorization、CSRF 或私钥内容。

安装、应用设置和证书授权阶段的日志写入飞牛提供的 `TRIM_TEMP_LOGFILE`，供应用中心显示错误；不由 root 打开应用用户可写的运行日志文件。

排查时可在应用进程环境中设置 `FERRY_LOG_LEVEL=debug` 后重启，支持 `error`、`warn`、`info`、`debug`、`trace`、`off`。例如查看最近日志：

```sh
tail -n 100 /vol1/@appdata/ferry/ferry.log
```

日志当前使用单文件追加，没有自动轮转。

## 卸载

卸载向导提供“保留数据”和“删除全部应用数据”选项，默认保留。两种方式都会先停止 Ferry，并撤销证书目录、索引和相关父目录中属于当前应用 UID 的访问及默认 ACL，保留其他用户的 ACL。授权撤销失败时停止卸载流程，避免遗留授权。选择删除后，再清空飞牛分配给 Ferry 的 `var`、`etc`、`tmp`、`home` 目录，包含规则、HTTPS 设置、日志、PID 和锁文件；程序和桌面入口由飞牛应用中心移除。清理目录前会校验其真实路径属于本应用。

飞牛系统中申请的证书由系统管理，Ferry 只读取证书，卸载不会删除它们。

## 构建

项目仅面向 Linux / fnOS：

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

[GitHub Actions](.github/workflows/fpk.yml) 使用固定 Rust 1.100.0 工具链和 musl 构建 x86-64 FPK。可手动运行 `Build fnOS FPK`，或推送与 [manifest](fpk/manifest) 版本一致的标签，当前为 `v0.1.1`。流程会校验 Cargo 与 manifest 版本一致；手动运行或推送标签后，在该次运行的 Artifacts 中下载 `ferry-fpk`，内含 `ferry-0.1.1-x86.fpk` 和校验文件。PR 只执行检查和编译，不生成安装包；当前流程不自动创建 GitHub Release。打包使用[飞牛官方 fnpack](https://developer.fnnas.com/docs/cli/fnpack/)，生成供手动安装测试的未签名包。管理与站点分离的架构参考 [SiteStation](https://github.com/mrxxaxx/sitestation)；飞牛网关接入见[官方文档](https://developer.fnnas.com/docs/core-concepts/gateway-registration/)。

## 代码组织

Rust 源码按职责平铺在 `src` 下，不额外创建模块目录。

- `proxy.rs`、`store.rs`：域名路由、上游连接池、流式转发和规则持久化。
- `gateway.rs`：飞牛 Unix Socket 与管理员鉴权。
- `dashboard.rs`：服务列表与编辑、删除弹窗，使用 CSRF 和安全响应头。`assets/dashboard.js` 仅处理原生弹窗的显示与关闭，配置仍通过普通 HTML 表单提交。
- `https_config.rs`：统一 HTTPS 配置校验与读取；`fnos_certs.rs` 封装系统私有证书索引适配。
- `certificate_access.rs`：安装、配置、启动和卸载时执行的一次性 ACL 准备与撤销命令，供 root 生命周期脚本调用。
- `tls.rs`、`http_redirect.rs`：TLS 证书选择、按内容更新与 HTTP 跳转。
- `config_io.rs`：有界文件读取与 JSON 原子写入。

现有测试覆盖转发、WebSocket、SSE、管理员鉴权、规则冲突、ACL mask 计算、目录边界及无效证书拒绝。仓库不保留测试证书；真实 TLS 握手、系统证书续期、证书文件读取权限和网关 UID 需在目标 fnOS 版本上验证。
