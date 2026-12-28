# Cloud Run VLESS-XHTTP 接入 NodeHub 指南（方案 B）

本目录提供与 **NodeHub 深度原生对接** 的 Cloud Run 单容器 VLESS-XHTTP（端到端 h2c）部署提示词。

相比原版独立面板（Firebase Auth + Firestore）：
- **无需为每个地区单独配置 Firebase Auth / Firestore**：NodeHub 主控统一管理所有用户、分组、流量额度与订阅。
- **彻底解决缩容到 0 后必须手动重登恢复的痛点**：Cloud Run 冷启动时自动调用 NodeHub `/agent/v1/config` 拉取最新活跃用户并拉起 Xray。
- **精确计费与自动踢人**：定时、热重载前以及容器缩容收到 `SIGTERM` 时自动通过 Xray `statsquery` 上报每用户流量到 `/agent/v1/report`，到期或超额用户自动失效；若全部用户被停用/超额会主动停止 Xray 断开连接。
- **免离线告警**：在 NodeHub 勾选 **Serverless / Cloud Run 模式** 后，缩容到 0 显示「休眠待命」，不触发离线告警轰炸。

---

## 接入步骤

### 1. 在 NodeHub 添加 Serverless 服务器
1. 打开 NodeHub 后台 → **服务器 → 添加服务器**。
2. 填写：
   - **名称**：例如 `US-LA-CloudRun`
   - **地区代码**：两位 ISO 代码（`US` / `GB` / `DE` / `BE` / `SG` / `TW` / `IN`）
   - **连接地址**：Cloud Run 最终域名（`.run.app` 或 `.cloud.run`，也可部署完拿到域名后再回来编辑补填）
   - 勾选 **Serverless / Cloud Run 模式**
3. 保存后，弹窗会直接给出 `NODEHUB_MASTER` 和 `NODEHUB_TOKEN`，复制保存。

### 2. 在 NodeHub 创建 Cloud Run 节点
1. 打开 **节点 → 高级节点**，选择刚创建的 Serverless 服务器。
2. 点击表单中的 **「⚡ 一键填入 Cloud Run VLESS-XHTTP 推荐配置」**，自动填好：
   - 协议：`vless` / 内核：`xray` / 端口：`443`
   - 传输：`xhttp` / 路径：`/xhttp`（可改为自定义随机路径）
   - 安全：`tls` / 证书：`external`（外部托管 TLS，不带 `allowInsecure`） / ALPN：`h2`
   - XHTTP 模式：`stream-one`
   - XHTTP Extra：`{"xmux":{"maxConcurrency":"8-16","maxConnections":0,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000"}}`
3. **客户端协议兼容说明**：
   - **V2Ray / v2rayN / v2rayNG / Clash Meta (Mihomo)**：直接使用上述 `vless + xhttp` 节点即可。
   - **sing-box**：sing-box 暂不支持 `xhttp`；由于 Cloud Run 启用 `--use-http2`（端到端 h2c）时**不支持 WebSocket**但**原生支持 gRPC**，如需兼容 sing-box，可在同一台 Cloud Run 服务器上再建一个 **443 端口、`vless` + `grpc`、证书 `external`、ALPN `h2`、自定义 `service_name`** 的节点，NodeHub 已支持外部 TLS 节点按不同路由共用 443 端口。
   - **Surge**：Surge 不支持 VLESS；若需兼容 Surge，需单独部署不带 `--use-http2` 的 `vmess/trojan + ws` 服务。

### 3. 使用对应地区提示词部署 Cloud Run
将本目录下对应地区的提示词发送给 AI 执行部署（或基于 `通用模板.txt` 自定义地区）：
- `美国.txt`（`us-west2` 洛杉矶）
- `英国.txt`（`europe-west2` 伦敦）
- `德国.txt`（`europe-west3` 法兰克福）
- `比利时.txt`（`europe-west1` 圣吉斯兰）
- `新加坡.txt`（`asia-southeast1` 新加坡）
- `台湾.txt`（`asia-east1` 彰化）
- `印度.txt`（`asia-south1` 孟买）

> **注意**：部署完成后如果使用了默认 `.run.app` 域名，记得回到 NodeHub 把实际域名填到该服务器的「连接地址」和节点的 `SNI` 中，客户端刷新订阅即可使用。
