# sshkeyd

design 上的 SSH 公钥写入特权守护进程。经 mTLS 接收 homepage 的请求，安全、原子、可审计地写 `~/.ssh/authorized_keys`。设计见 homepage 仓库 `docs/superpowers/specs/2026-07-24-sshkeyd-daemon-design.md`。

## 构建（本地交叉编译，design 无 Go）
```bash
GOOS=linux GOARCH=amd64 go build -o sshkeyd ./cmd/sshkeyd
```

## 测试
```bash
go test ./...
```

## CA 生成（本地，需 cfssl）
```bash
./deploy/ca/gen.sh ./ca-out
# 上传 ca.pem + server.{pem,key} 到 design /etc/sshkeyd/
# client.{pem,key} 注入 homepage 容器（docker secret）
# ca-key.pem 留本地，绝不上 design
```

### 无 cfssl 时的 openssl fallback（openssl 1.0.2k，RSA 2048）
```bash
# CA（自签，10 年）
openssl req -x509 -newkey rsa:2048 -keyout ca-key.pem -out ca.pem -days 3650 -nodes \
  -subj "/CN=sshkeyd-ca"
# 服务端证书（CSR → CA 签发，10 年，CN=sshkeyd）
openssl req -newkey rsa:2048 -keyout server.key -out server.csr -nodes -subj "/CN=sshkeyd"
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -out server.crt -days 3650
# 客户端证书（90 天，CN=homepage）—— 注意 1.0.2k 的 openssl ca 需先配置 [usr_cert]
openssl req -newkey rsa:2048 -keyout client.key -out client.csr -nodes -subj "/CN=homepage"
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -out client.pem -days 90
# 查客户端证书 SN（吊销时用十进制）：
openssl x509 -in client.pem -noout -serial | cut -d= -f2 | tr '[:upper:]' '[:lower:]'
# SN 为十六进制；revoked-serials.txt 需填十进制，可用 printf '%d' 0x<HEX> 转换
```

## 部署到 design
```bash
scp sshkeyd monitor@design:/usr/local/bin/sshkeyd
scp deploy/sshkeyd.service monitor@design:/tmp/   # root 安装到 /etc/systemd/system/
scp deploy/config.example.toml monitor@design:/etc/sshkeyd/config.toml
# design 上（root，csh 注意用 bash -s 或 sh）：
#   systemctl daemon-reload && systemctl enable --now sshkeyd
```

配置字段对应 `internal/config/config.go` 的 `Config` 结构（TOML tag）：`listen` / `ca_cert` / `server_cert` / `server_key` / `revoked_serials` / `home_root` / `min_uid` / `audit_log`。`min_uid` 缺省（填 0）时代码默认 1000。`listen` 用容器网关地址 `172.17.0.1:9222` 以便 homepage 容器经宿主 docker0 访问。

## 吊销客户端证书
把证书 SN（**十进制**）追加到 design `/etc/sshkeyd/revoked-serials.txt`，然后 **重启** 服务使新吊销列表生效：
```bash
systemctl restart sshkeyd
```
> 注：吊销列表在启动时一次性加载（`mtls.NewServerConfig` → `LoadRevokedSerials`），当前**无 SIGHUP/热重载**机制；改吊销列表后必须 restart，不能只 reload。文件不存在或为空视为「无吊销」（daemon 可先于文件启动）。行首 `#` 与空行被忽略。

## 轮换
客户端证书 90 天到期前本地重签（`./deploy/ca/gen.sh` 或上面 openssl 流程）+ 推新证书到 homepage 容器（docker secret 更新后重启容器）；CA/服务端证书不变。重签后的旧证书如要立即失效，按上面「吊销」流程把旧 SN 写入 `revoked-serials.txt` 并 restart sshkeyd。
