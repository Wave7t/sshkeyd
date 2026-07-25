#!/usr/bin/env bash
# 在本地（Mac）运行，生成私有 CA + 服务端/客户端证书。CA 私钥 ca-key.pem 留本地，不上 design。
set -euo pipefail
OUT="${1:-./ca-out}"; mkdir -p "$OUT"
# CA
cat > "$OUT/ca-csr.json" <<'JSON'
{"CN":"sshkeyd-ca","key":{"algo":"rsa","size":2048},"names":[{"CN":"sshkeyd-ca"}]}
JSON
cfssl gencert -initca "$OUT/ca-csr.json" | cfssljson -bare "$OUT/ca"
# 服务端证书（10 年）。hosts=SAN：填 daemon 监听地址（design homepage_default 网关 172.20.0.1，
# homepage 容器经此 IP 访问 daemon，故须为 IP SAN；改部署环境时同步改此处与 config.toml）。
cat > "$OUT/server-csr.json" <<'JSON'
{"CN":"sshkeyd","key":{"algo":"rsa","size":2048},"hosts":["172.20.0.1"]}
JSON
cfssl gencert -ca "$OUT/ca.pem" -ca-key "$OUT/ca-key.pem" -expiry 87600h "$OUT/server-csr.json" | cfssljson -bare "$OUT/server"
# 客户端证书（90 天，CN=homepage）
cat > "$OUT/client-csr.json" <<'JSON'
{"CN":"homepage","key":{"algo":"rsa","size":2048}}
JSON
cfssl gencert -ca "$OUT/ca.pem" -ca-key "$OUT/ca-key.pem" -expiry 2160h "$OUT/client-csr.json" | cfssljson -bare "$OUT/client"
echo "生成完成：$OUT"
echo "上传到 design：ca.pem + server.{pem,key} -> /etc/sshkeyd/{ca.pem,server.crt,server.key}"
echo "客户端证书 client.{pem,key} 注入 homepage 容器（docker secret）。ca-key.pem 留本地！"
# openssl 1.0.2k fallback：见 README（无 cfssl 时用 openssl req -x509 + openssl ca 传统流程）
