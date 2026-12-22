# Docker 轻量部署与 SWAG 反代指南

## 1. 无头 OAuth2 凭证准备（一次登录，长期复用）

在已登录 Google Colab 的 Windows / macOS 本机执行：

```powershell
# 建议设置口令加密凭证包
$env:LLM_KEYRING_PASSPHRASE = "your-strong-passphrase"
python llm.py auth export .\state\colab_auth.bundle
```

将 `colab_auth.bundle` 安全拷贝至 Linux 服务器 `./state/` 目录后导入容器：

```bash
docker compose run --rm -e LLM_KEYRING_PASSPHRASE="your-strong-passphrase" \
  deepseek-colab python3 /app/llm.py auth import /data/state/colab_auth.bundle
rm ./state/colab_auth.bundle
```

也可跳过导出，直接交互登录一次：

```bash
docker compose run --rm -it deepseek-colab python3 /app/llm.py setup
```

## 2. 启动容器与可选 Cloudflare Tunnel

```bash
cp .env.example .env
# 编辑 .env，设置 LLM_ALLOWED_HOSTS、LLM_ADMIN_KEY（留空自动生成在 ./state/admin_key）
docker compose up -d

# 如需同时启动常驻 Cloudflare Tunnel（模式 A：网关唤醒开卡）
docker compose --profile tunnel up -d
```

容器停机（`docker compose stop` / `down`）默认触发 `STOP_VM_ON_EXIT=1`，在 `stop_grace_period: 45s` 内自动擦除远端密钥并释放 Colab G4 实例，杜绝幽灵计费。

## 3. 接入 LinuxServer SWAG 反代与 Fail2ban

1. 将 `deepseek-colab` 接入 SWAG 所在 Docker 网络（取消 `docker-compose.yml` 中 `swag` 网络注释）。
2. 复制 `deploy/swag/deepseek-colab.subdomain.conf.sample` 为 `/config/nginx/proxy-confs/deepseek-colab.subdomain.conf`（或 subfolder 版本）。
3. 取消注释 `location /` 中的 **Authelia**（推荐）或 **Basic Auth**（`docker exec -it swag htpasswd -bc /config/nginx/.htpasswd admin PASS`）以实现「反代层 + 应用层 Admin Key」双重保护；`/v1/*` 保持免网页 SSO 跳转，以便 Cursor / OpenCode / OpenAI SDK 使用 `Bearer sk-ds41-*` 直连。
4. 将 `./state/security.log` 只读挂载进 SWAG 的 `/logs/deepseek-colab/security.log`，复制 `fail2ban/filter.d/deepseek-colab.conf` 与 `jail.local.sample` 配置，重启 SWAG 即可生效。
