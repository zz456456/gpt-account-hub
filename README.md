# GPT Account Hub · GPT 账号管家

在一个本地 Web 界面中，管理 ChatGPT 账号、2FA、Token 和 OAuth 授权。

GPT 账号管家是一款基于 Python、Flask 和 SQLite 的账号管理工具。支持批量导入账号、轮换两步验证密钥、换绑邮箱、检查登录状态、查询订阅与 Codex 额度，以及导出 Sub2API / CPA 格式的 OAuth 凭证。账号数据保存在本地，无需额外部署数据库。

[快速开始](#快速开始) · [功能介绍](#功能介绍) · [配置说明](#配置说明) · [详细使用与 API](docs/usage.md)

## 功能介绍

| 功能 | 说明 |
| --- | --- |
| 账号管理 | 文本批量导入、凭据复制、单个或批量删除，查看账号状态与任务日志 |
| 2FA 管理 | 轮换 TOTP 密钥、查看动态验证码，支持中断后的密钥激活恢复 |
| 退出全部设备 | 修改 2FA 后自动退出全部设备；退出失败可单独重试 |
| 账号查活 | 验证已保存的 ChatGPT Token，失效时使用密码和当前 2FA 重新登录 |
| 订阅与额度 | 查询账号订阅、不同工作区的 Codex 额度及刷新时间 |
| 定时检查 | 自定义 1–1440 分钟检查间隔，确认 Token 失效后尝试自动重新登录 |
| 邮箱换绑 | 身份验证、新邮箱验证码确认，以及结果不确定时的换绑核对 |
| OAuth 授权 | 通过 HTTP 协议完成 Codex OAuth 授权，支持页面提交额外验证码 |
| 凭证导出 | 导出 Sub2API JSON 或 CLIProxyAPI（CPA）认证文件，多账号 CPA 导出为 ZIP |
| 代理设置 | 账号独立代理、临时代理、代理池、上游代理链与出口测试 |
| 任务控制 | 有界任务队列、并发限制、账号操作互斥、任务停止与状态持久化 |
| Web 界面 | 中文界面、深浅色主题，适配桌面与手机布局 |

### 2FA 轮换与恢复

使用账号密码和当前 TOTP 密钥登录，在同一个会话中关闭旧 2FA、申请并激活新密钥。新密钥在激活前保存，遇到激活失败或程序中断时，可从「待恢复」状态继续操作。

新密钥确认激活并保存后，自动请求退出全部设备。退出失败不会丢失新密钥，可单独重试退出，无需再次轮换 2FA。

### 查活、订阅与定时检查

优先验证本地 Token，仅在缺少 Token 或确认失效时尝试重新登录。网络异常、限流等无法确认账号状态的情况显示为「未确认」。**Token 失效不代表账号被封禁。**

支持查询订阅和 Codex 的 5 小时 / 每周额度，显示剩余比例与刷新时间。定时检查在服务端运行，关闭浏览器后仍可继续；需要额外邮箱验证时，在页面提交验证码。

### OAuth 授权与导出

使用已保存的账号凭据完成 HTTP 协议授权，无需启动授权浏览器或手动粘贴回调地址。遇到邮箱、手机号或短信验证时，可在页面提交信息继续任务。

| 导出格式 | 生成文件 | 用途 |
| --- | --- | --- |
| Sub2API | `sub2api-accounts.json` | 从 Sub2API 账号数据入口导入，可选择包含账号代理 |
| CPA 单账号 | 认证 JSON 文件 | 上传至 CLIProxyAPI |
| CPA 多账号 | `cpa-auth-files.zip` | 解压后批量上传认证文件 |

OAuth 凭证独立保存。成功换绑邮箱或确认退出全部设备后，会清除本地旧 OAuth 凭证，需重新授权后导出。授权流程、代理兼容性及验证限制见[详细文档](docs/usage.md#oauth-协议授权与-sub2api--cpa-导出)。

## 快速开始

### 环境要求

- Python **3.11+**
- Node.js **18+**，用于登录流程中的 Sentinel SDK，无需安装 npm 依赖
- 能够访问相关 ChatGPT / OpenAI 服务的网络环境

先下载或克隆本仓库：

```bash
git clone https://github.com/zz456456/gpt-account-hub.git
cd gpt-account-hub
```

然后根据系统，在项目根目录执行以下命令。

### Windows PowerShell

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
```

安装依赖后，也可以双击根目录的 `start.bat` 启动。

### Linux / macOS

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

启动后访问 **<http://127.0.0.1:18680>**。

服务默认仅监听本机，**当前没有访问口令或用户认证**，请保持本地访问。数据库与导出文件包含敏感凭据，不应上传至公开仓库。请以单进程运行，避免多个实例同时操作同一数据目录。

## 使用方法

1. 在页面输入框粘贴账号信息，点击「导入账号」。
2. 使用账号行内按钮执行查活、查套餐、修改 2FA、换绑邮箱或 OAuth 授权；也可勾选多个账号批量操作。
3. 任务需要额外验证时，在对应账号行提交验证码；通过「日志」查看执行过程。
4. 修改 2FA 后，及时复制并保存新凭据；OAuth 授权成功后，选择所需格式导出。

### 导入格式

每行一个账号，依次填写 **邮箱、ChatGPT 登录密码、当前 2FA Base32 密钥**：

```text
user1@example.com----your-password----JBSWY3DPEHPK3PXP
user2@example.com---your-password---JBSWY3DPEHPK3PXP
user3@example.com--your-password--JBSWY3DPEHPK3PXP
user4@example.com|your-password|JBSWY3DPEHPK3PXP
```

以上均为示例数据。支持 `----`、`---`、`--`、`|` 四种分隔符，同一行需使用相同分隔符，多行可以混用。每次支持导入 1–5000 个账号，无需填写 Token；当前导入入口仅接受三字段文本，不支持文件、JSON 或四字段格式。

同一邮箱再次导入会更新凭据并保留已设置的代理。正在执行任务或存在待恢复状态的账号会限制覆盖，具体以页面提示为准。导入采用事务处理，一条校验失败则整批不写入。

## 配置说明

将根目录的 [`.env.example`](.env.example) 复制为 `.env`，按需修改后重启服务。程序只加载本项目目录的 `.env`，系统环境变量优先。

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `TWOFA_HOST` | `127.0.0.1` | Web 服务监听地址 |
| `TWOFA_PORT` | `18680` | Web 服务端口 |
| `TWOFA_WORKERS` | `4` | 并发任务数，范围 1–16 |
| `TWOFA_QUEUE_LIMIT` | `200` | 未完成任务数量上限，范围 1–5000 |
| `TWOFA_OTP_TIMEOUT` | `300` | 等待额外验证码的超时时间，单位为秒 |
| `TWOFA_DATA_DIR` | 项目下的 `data/` | 数据目录，建议使用绝对路径 |
| `PROTOCOL_HTTP_CLIENT` | `curl_cffi` | HTTP 客户端，可选 `wreq` |
| `NODE_EXECUTABLE` | 自动查找 | 可选，指定 Node.js 可执行文件路径 |
| `PROXY_POOL` | `[]` | 代理池，填写 JSON 数组 |
| `PROXY_POOL_UPSTREAM_PROXY` | 空 | 可选，本地上游代理，用于代理链 |

定时检查的开关和间隔在 Web 页面设置，保存到数据库，重启后继续生效。

### 代理设置

可在账号行点击「设置代理」，支持常见 URL 和简写格式：

```text
127.0.0.1:7897
http://username:password@proxy.example.com:8080
socks5h://username:password@proxy.example.com:1080
```

代理选择优先级为：**本次强制直连 → 本次指定代理 → 账号代理 → 代理池 → 直连**。同一次任务内使用同一会话与线路；代理配置无效或连接失败时会报错，不会自动切换为直连。

代理池配置示例：

```dotenv
PROXY_POOL='["socks5h://proxy.example.com:1080", "http://proxy.example.com:8080"]'
PROXY_POOL_UPSTREAM_PROXY="http://127.0.0.1:7897"
```

不需要代理链时，将 `PROXY_POOL_UPSTREAM_PROXY` 留空。更多格式、协议限制与代理链说明见[代理与 HTTP 客户端](docs/usage.md#代理与-http-客户端)。

### 可选 HTTP 客户端

默认使用 `curl_cffi`。如需切换为 `wreq`，先在项目虚拟环境中执行：

```bash
python -m pip install -r requirements-wreq.txt
```

再在 `.env` 中设置 `PROTOCOL_HTTP_CLIENT=wreq` 并重启。浏览器模拟配置见 `.env.example`。

## 数据与项目结构

```text
.
├── app.py              # Flask WebUI / API 入口
├── service.py          # 任务队列、2FA、查活与账号操作
├── storage.py          # SQLite 持久化存储
├── token_monitor.py    # 定时 Token 检查
├── oauth_service.py    # OAuth 授权任务
├── oauth_export.py     # Sub2API / CPA 导出
├── protocol/           # 登录、2FA、邮箱换绑与代理协议
├── sentinel/           # Sentinel SDK 与 Node.js 资源
├── settings/           # 项目配置
├── static/             # Web 页面、样式与脚本
├── tests/              # 单元测试与浏览器检查
├── docs/usage.md       # 详细操作与 API 参考
└── data/               # 运行时自动生成的本地数据
```

账号、密码、Token、2FA 密钥及设置保存在 `data/twofa.sqlite3`，任务日志保存在 `data/logs/`。凭据以可读取形式保存在本地，备份时请妥善保护整个数据目录。`.env`、运行数据、缓存和虚拟环境已配置 Git 忽略规则。

OAuth 导出文件包含 Access / Refresh / ID Token；Sub2API 勾选「包含代理」时还会包含代理认证信息，但 OAuth 导出不包含 ChatGPT 密码或 2FA 密钥。

## 开发与验证

在已安装依赖的虚拟环境中运行：

```bash
python -m unittest discover -s tests -v
node --check static/app.js
```

可选浏览器检查需要额外安装 Playwright，并在本机安装 Chrome，运行方式见[详细文档](docs/usage.md#验证)。测试通过模拟 HTTP 响应验证主要流程，不能替代真实远端服务的兼容性验证。

## 使用限制

- 本项目适合管理本人或已获授权的账号，是独立社区工具，与 OpenAI 官方无关联。
- 登录、2FA、邮箱换绑及 OAuth 依赖远端接口；接口变化或额外验证可能导致任务失败，具体以页面状态和日志为准。
- 邮箱换绑受账号资格、组织 / SSO、频次和冷却期等限制；OAuth 中尚未支持的补全资料、组织选择等步骤会显示失败提示。
- 停止任务会等待当前请求返回或超时，已经提交并生效的远端修改无法撤回。修改 2FA、退出设备或换绑邮箱前，请确认已保存必要凭据。

## 来源与许可

本项目从 [myfanhua/turb-gpt-free-register](https://github.com/myfanhua/turb-gpt-free-register) 提取并独立开发，其上游为 [xiaoguzuiniu/gpt-free-register](https://github.com/xiaoguzuiniu/gpt-free-register)。拆分基于提交 `105ffd3afb3ba14536481d6403aa73775ea41d01` 及拆分时已有的工作区修改，感谢原项目与上游贡献者。

采用 [MIT License](LICENSE)，保留原项目版权与许可声明。
