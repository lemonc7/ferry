# 飞牛反向代理

面向 NAS 管理员的 fnOS 原生应用。管理页走飞牛统一网关，站点走独立的 HTTPS 入口，按域名将请求转发到 NAS 或局域网内的 Web 服务。使用 Rust、Axum、rustls 和 Topcoat 服务端渲染；不提供静态站点托管、独立登录、DDNS 或证书签发。

```text
管理：飞牛桌面 → fnOS 统一网关 → 本地 Unix Socket → 管理员配置规则
站点：https://jellyfin.example.com/ → HTTPS 反代入口 → http://192.168.1.20:8096/
```

## 安装与启用

1. 在 x86-64 飞牛的应用中心手动安装 `.fpk`，从桌面打开「飞牛反向代理」。无需配置管理端口。
2. 在飞牛系统设置里配置 DDNS，并申请或导入覆盖 `jellyfin.example.com` 的浏览器可信证书。可直接为业务子域配置 DDNS，也可按 DNS 服务商的能力使用指向现有 DDNS 名称的 CNAME。确认该域名解析到实际的 HTTPS 入口。
3. 在应用的 `$TRIM_PKGVAR`（通常是 `/vol<n>/@appdata/ferry`）创建 `https.json`，配置 HTTPS 数据端口和要使用的系统证书，然后重启应用。不创建此文件时，只开启管理页。

   ```json
   {
     "listen": "0.0.0.0:8443",
     "certificates": {
       "source": "fnos",
       "domains": ["jellyfin.example.com"]
     }
   }
   ```

   `domains` 填的是**系统证书记录中的域名**，可以列多张证书，实际 TLS 握手按证书 SAN 匹配站点名。`0.0.0.0` 监听所有 IPv4 接口；只需特定接口时请填写对应地址。没有配置 HTTP 监听或明文回退。
4. 要让访问者直接打开 `https://jellyfin.example.com/`，必须把**对外的 TCP 443**交给该 HTTPS 入口。例如，将路由器公网 `443` 映射到 NAS 的 `8443`（同一入口上的域名由应用区分）。[飞牛可占用或重定向本机 80/443](https://help.fnnas.com/articles/v1/settings/port-customization)，应用不会修改这些设置。如果同一个公网 IP 的 `443` 已经用于飞牛桌面，不能同时直接映射到另一个端口；需要另一个地址或能按域名分流的前置网关。若内网 DNS 直接解析到 NAS，内网访问也需要有相应的 `443` 入口。
5. 在管理页新建规则：主机名 `jellyfin.example.com`，上游 `http://192.168.1.20:8096`，启用并保存。访问 `https://jellyfin.example.com/`，由 Jellyfin 负责站点登录。不要将飞牛管理域名本身用作代理站点。

### 系统证书和权限

`fnos` 模式只读适配已知的系统内部证书索引 `/usr/trim/etc/network_cert_all.conf`，仅接受证书目录 `/usr/trim/var/trim_connect/ssls` 内的证书和私钥路径；优先读取索引中的完整链。**这不是飞牛公开 API**，字段、路径和权限需在目标版本验证。应用维持非 root 包用户，不修改系统文件或权限，不读取未选中的证书私钥，不复制私钥到共享目录，也不会签发、导入或续期证书。每 30 秒重新读取选定证书，支持系统续签时换路径；读到无效更新时保留上次加载成功的证书，不回退到自签证书。

包用户必须能读取索引、穿过上级目录，并读取**所选证书和私钥**。如果系统私有路径不适合授权，另一种方式是由管理员通过受控的系统部署流程将同一张系统证书及其密钥发布到仅包用户可读、且能随续签更新的位置，再用以下配置读取 PEM。不要把私钥设置为全员可读或把长期运行的应用改成 root。

```json
{
  "listen": "0.0.0.0:8443",
  "certificates": {
    "source": "pem",
    "pairs": [{
      "fullchain": "/absolute/private/path/fullchain.pem",
      "privateKey": "/absolute/private/path/privkey.pem"
    }]
  }
}
```

HTTPS 配置无效、证书无法读取或端口被占用时，只关闭网站入口；飞牛管理页仍可打开，并显示原因，运行日志也会记录。修正配置后重启应用；已启动的监听器会自动重读同一来源的续期证书。

## 转发与权限

- 只匹配已启用的精确域名，拒绝 SNI 与 HTTP `Host` 不一致的请求。保留路径和查询，不加前缀；上游填 HTTP(S) 源地址，不带路径、查询或凭据。
- 支持 HTTP/1.1、WebSocket、SSE 和流式响应；HTTPS 上游验证系统信任链。转发源站登录需要的 Cookie 和 Authorization，剥离客户端伪造的飞牛身份头，并设置转发头。不代理 CONNECT，不重写响应中的绝对地址或 Cookie 域名。
- **管理入口仅飞牛管理员可访问**。飞牛统一网关负责会话校验，应用再检查管理员身份；私有 `0600` Socket 验证 Unix 对端 UID。UID `0` 是现有部署假设，不是官方稳定契约，需在目标 fnOS 版本验证。数据入口不复用飞牛登录，未经验证的外部访客能访问所启用的站点；不要转发没有适当认证的内网管理服务。站点和飞牛管理页使用不同主机名；管理会话 Cookie 不要设置为两个主机共享的父域。只转发信任的上游。
- 规则、PID、日志和锁保存在 `$TRIM_PKGVAR`，不使用 `@appshare`。新规则只有 `name`、`host`、`upstream`、`enabled`。旧路径规则不会自动迁移；升级前备份并移走旧规则文件，再在管理页重建。

## 构建

项目仅面向 Linux / fnOS：

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

[GitHub Actions](.github/workflows/fpk.yml) 使用固定 Rust 工具链和 musl 构建 x86-64 FPK。可手动运行 `Build fnOS FPK`，或推送与 [manifest](fpk/manifest) 版本一致的标签。打包使用[飞牛官方 fnpack](https://developer.fnnas.com/docs/cli/fnpack/)。管理与站点分离的架构参考 [SiteStation](https://github.com/mrxxaxx/sitestation)；飞牛网关接入见[官方文档](https://developer.fnnas.com/docs/core-concepts/gateway-registration/)。
