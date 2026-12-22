# DeepSeek-Colab (1214 + 1017) 全栈使用与部署指南

基于 [`leonxger/deepseek-colab`](https://github.com/leonxger/deepseek-colab) Fork 增强，在 **100% 保留原版 `DeepSeek-V4.1-Flash-1017` 与全部 22 个无损 CUDA/图融合补丁** 的基础上，完成 **`DeepSeek-V4.1-Flash-1214` 原生满速适配**，并补齐零风控 G4 抢卡、三级防烧钱看门狗、双权鉴权防爬、双模 Cloudflare Tunnel、Windows 原生托盘桌面端及 Docker + SWAG 反代套件。

---

## 一、模型矩阵与增强开关（默认满血开启）

| 维度 | `1214`（默认） | `1017`（完整保留） |
| :--- | :--- | :--- |
| 分片结构 | 7 分片（Engram 位于 **Shard 3/7**） | 6 分片（Engram 位于 **Shard 6/6**） |
| 无监管版本 | `AtomicChat 1214 Uncensored`（已预合并 82 张量，免补丁拼接） | `ISTA-DASLab 1017` + `AtomicChat` 82 张量在线拼接 |
| 标准监管版本 | `AtomicChat 1214 GSQ-RCO` | `ISTA-DASLab 1017`（`--censored`） |
| 零错字拼写词典 (`--engram`) | 默认 `full`（**110.6 GB `IQ4_NL` 满血全内存常驻**）；可选 `compact`（84.5 GB `Q3_K`）或 `lite`（稀疏头极速启动） | 默认 `full`（110.6 GB `IQ4_NL`）；可选 `lite` |
| 看图写代码 (`Vision`) | 默认开启（专属 `mmproj-DeepSeek-V4.1-Flash-1214-BF16.gguf`） | 默认开启（`mmproj-DeepSeek-V4.1-Flash-1017-BF16.gguf`） |
| 投机草稿加速 (`DSpark`) | 默认开启（同代 `dspark-DeepSeek-V4.1-Flash-1214-Q8_0.gguf`） | 默认开启（`dspark-DeepSeek-V4.1-Flash-1017-Q8_0.gguf`） |
| 并行工具调用模板 | 内置 `vm/chat_template_1214.jinja`（修复 `minja` 兼容性） | 内置 GGUF 模板 |
| 预期解码速度（G4 96G） | 默认看图 262K `~105.4 tok/s` / `--fast` 纯文本 131K `~118.4 tok/s` | 默认 `105.6 tok/s` / `--fast` `118.7 tok/s` |

> **说明**：由于本架构直接在 `184 GB /mnt/ram` 内存盘流式加载，并通过 `vm/punch.py` 将已入显存的 `~72 GB` 权重副本打洞释放，因此默认就能把 **`110.6 GB IQ4_NL` 满血零错字词典** 100% 锁进 DDR5 内存，零磁盘 Swap、零断词拼写错误。

---

## 二、快速启动（CLI 与 Windows 桌面端）

### 1. Windows 原生托盘桌面端（推荐）

```powershell
# 首次创建 desktop\.venv 并生成图标
powershell -ExecutionPolicy Bypass -File .\desktop\setup_desktop.ps1

# 生成桌面与开始菜单快捷方式「DeepSeek-Colab 控制台.lnk」
powershell -ExecutionPolicy Bypass -File .\desktop\create_shortcut.ps1

# 也可直接双击项目根目录的无黑框启动器（支持随 Nextcloud 同步并在新电脑自动初始化 .venv）
# DeepSeek-Colab 控制台.vbs

# 或命令行启动
python llm.py desktop
```

- **单实例唤醒**：重复双击自动唤醒已有托盘主窗口，不重复起进程；
- **防误关保护**：未开卡（`off`）点 `×` 直接彻底退出零驻留；运行或排队抢卡时点 `×` 弹出 `收起到系统托盘` 或 `立即退租并退出`；
- **电源保护钩子**：监听 Windows 休眠 / 注销 / 关机事件（`WM_POWERBROADCAST` / `WM_QUERYENDSESSION`），休眠关机前自动触发紧急退租释放 G4。

### 2. 命令行启动

```powershell
# 默认：1214 + 无监管 + 110.6G 满血零错字词典 + 看图写代码 + DSpark + 262K 上下文
python llm.py up

# 纯文本极速写代码档（关闭看图，131K 上下文，开启 PCIe DMA Copy Engine）
python llm.py up --fast

# 切换为紧凑拼写词典 / 原版 1017 / 官方标准监管版
python llm.py up --model 1214 --engram compact
python llm.py up --model 1017
python llm.py up --censored

# 一键停止并释放云端 G4（双轨结算写入 state/billing_ledger.jsonl）
python llm.py down
```

---

## 三、双权鉴权、防爬与客户端密钥管理

- **`Admin Key` (`state/admin_key`, `adm-ds41-...`)**：专用于登录 Web 控制面板（`HttpOnly; SameSite=Strict` Cookie + CSRF Token）及调用 `/api/admin/*`。
- **客户端推理 `sk-*` Key**：仅能访问 `/v1/*`，可独立控制 **`allow_cold_start`（是否允许关机态触发冷启动开卡）**、RPM 限流、冻结与删除：

```powershell
python llm.py key list
python llm.py key add "外部测试" --no-cold-start --rpm 20
python llm.py key revoke <key_id>
python llm.py key admin-rotate
```

- **纵深安全防护**：全密钥恒定时间比对；仅采信 `TRUSTED_PROXIES` 转发的真实 IP；60 秒失败 5 次自动封禁 15 分钟并写入 `state/security.log` 供 SWAG Fail2ban 联动；内置 `/robots.txt` 与 `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet`；日志自动脱敏所有密钥/Token/邮箱。

---

## 四、Cloudflare Tunnel 双模接入

- **模式 A（默认：`gateway`）**：隧道常驻于本机或 Docker 容器侧（24 小时在线），携带允许唤醒的 `sk-*` Key 请求到达时自动排队拉起 G4。
- **模式 B（可选：`vm`）**：G4 运行期间在 Colab VM 内拉起 `cloudflared` 直连 `vm/gate.py`（已同步启用密钥的 SHA-256 哈希，零明文泄露），获最低公网延迟并同步刷新看门狗活跃计时。

```powershell
# 配置固定域名 Tunnel Token（走 stdin 与环境变量，不进命令行参数）
$env:CF_TOKEN | python llm.py tunnel config --mode gateway --domain ds.example.com --token-stdin
python llm.py tunnel on
python llm.py tunnel off
```

---

## 五、零风控 G4 抢卡与三级看门狗

1. **零风控官方 OAuth2 抢卡 (`core/allocator.py`)**：绝不模拟浏览器点击；先查余额与线上实例防重复开卡；`HTTP 412` 精准区分「自身占用配额（立即快停）」与「机房缺卡（抖动退避排队）」；遇 `Timeout/429/5xx` **保持同一 `notebook_hash` UUID** 防幽灵双开；分配后 2 秒内实测 `nvidia-smi >= 85 GiB`，降级卡立刻退租重排。
2. **三级联动看门狗**：
   - 网关监控线程（融合本地请求与 VM 直连 `activity.json`，活跃期内每 10 分钟合法心跳）；
   - 本地独立脱机守护进程 `_watchdog` + Windows 休眠/关机退租钩子；
   - 云端 VM 内置死人开关 `vm/vm_watchdog.py`（失联超 15 分钟 / 空闲超限 / 总时长超限 / `llama-server` 崩溃时，自动擦除 `/content/secrets` 并终止运行时）。

---

## 六、Docker 轻量部署与 SWAG 反代

详见 [`deploy/README.md`](../deploy/README.md)。镜像基于 `python:3.12-slim`（无 PyTorch/CUDA 膨胀），内置 `core/headless_keyring.py` 无头 OAuth 持久化存储，支持 `PUID`/`PGID`、`STOP_VM_ON_EXIT=1` 优雅停机退租，以及 SWAG `/v1/*` 免 SSO 分流、管理台 Authelia / BasicAuth 模板与 Fail2ban 过滤规则。
