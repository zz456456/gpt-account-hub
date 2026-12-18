# GPT 账号管家：详细使用与 API

[返回项目首页](../README.md)

提供独立 WebUI、任务队列和 SQLite 数据库。使用原项目的查活协议，通过邮箱、ChatGPT 密码和当前 TOTP 密钥重新登录获取 Token，然后在同一个会话里直接关闭旧 2FA、申请并激活新 2FA。

## 启动

需要 Python 3.11+、Node.js 18+。Node.js 用于密码登录所需的 Sentinel SDK，无需安装 npm 依赖或浏览器。

Windows PowerShell：

```powershell
# 在项目根目录执行
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
```

安装依赖后也可双击 `start.bat`。默认访问 <http://127.0.0.1:18680>，无需访问口令，页面自动加载账号。

Linux / macOS 使用 `.venv/bin/python`。可复制 `.env.example` 为 `.env` 配置端口、并发数等，只读取本项目目录的 `.env`，系统环境变量优先。请使用单进程运行，避免多个实例操作同一数据目录。

## 导入与修改

在页面输入框粘贴文本，每行一个账号，支持以下四种格式：

```text
user@example.com----密码----2FA密钥
user@example.com---密码---2FA密钥
user@example.com--密码--2FA密钥
user@example.com|密码|2FA密钥
```

同一行使用相同分隔符，多行可混用不同格式。三个字段均不能为空，密码是 ChatGPT 登录密码，密钥是当前 2FA 的 Base32 密钥。无需填写 Token。文件导入、JSON 导入和四字段格式均已移除。

1. 在输入框粘贴账号，点击“导入账号”。
2. 点击单个账号的“修改”，或选中多个账号后点击“批量修改 2FA”。
3. 每次任务通过原项目查活协议完整登录：登录页 → Providers/Session/CSRF/Session → Signin → Authorize → 密码 → 当前 TOTP（如有）→ OAuth callback → Session/AT。
4. 新 Token 保存后，继续使用同一会话关闭旧 2FA，立即申请并激活新 2FA；不再次发起密码重认证。新密钥确认并保存后，自动提交退出全部设备请求，包括当前登录会话。
5. 邮箱和密码各有独立的复制按钮。密码默认遮挡，点击眼睛图标可查看。点击“复制密钥”复制当前密钥，“看验证码”显示动态码与刷新倒计时，“日志”查看本次过程。请及时复制并保存新凭证。再次导入请粘贴三字段文本。

如果服务端额外要求邮箱验证，任务会显示“等待邮箱验证码”，点击“输入验证码”即可继续，默认等待 300 秒。

勾选账号后点击“复制登录凭据”，将按 `邮箱----密码---2FA密钥` 格式复制到剪贴板，每个账号一行。复制使用当前保存的密码和 2FA 密钥；未选择账号或选中账号仍在执行任务、待恢复 2FA、待核对邮箱换绑时按钮不可用。凭据缺失时整批不复制并提示原因。

旧 2FA 确认关闭后旧密钥失效。新密钥在激活前保存，激活失败或程序中断后，可点击“待恢复”账号所在行的“恢复”继续激活已保存的密钥。重新登录时会按服务端 MFA 因子使用保存的当前密钥或匹配的待激活密钥。

相同邮箱再次导入会更新凭证。正在执行或保有待恢复密钥的账号禁止覆盖。导入操作具有事务性，一条不合规则整批不写入。

点击账号行的“删除”可删除单个账号，勾选后点击“删除选中账号”可批量删除。确认后永久移除本地凭证、待恢复密钥和任务日志，不会注销远端 ChatGPT 账号，请先备份凭证。正在排队或执行的账号禁止删除；批量删除中如有账号不存在或正在执行，整批不删除。

## 查活与查套餐

账号列表设有独立的“查活”和“套餐”列，分别提供“查活”和“查套餐”按钮，勾选账号后可使用“批量查活”和“批量查套餐”。查询共用现有队列、并发限制、账号锁定、代理设置、日志和邮箱验证码入口，不修改 2FA 或退出设备。

- **查活**：先用本地保存的 Token 请求 `/backend-api/me` 验证有效性；没有 Token、接口返回 401 或返回的邮箱不匹配时，使用密码和当前 2FA 登录，立即保存新 Token，再验证有效性。每次任务最多重新登录一次；新 Token 仍无效时清空并提示失败。网络超时、403、限流和服务异常显示“未确认”，保留原 Token 供重试。
- **查套餐**：先完成 Token 检查，再请求 `/backend-api/accounts/check/v4-2023-04-27` 获取当前订阅，并按工作区请求 `/backend-api/wham/usage` 获取 Codex 额度。套餐下方显示 5 小时 / 每周的剩余百分比和各自的刷新时间（本机时区），点击套餐旁的刷新按钮或“批量查套餐”一起更新。未返回的数值和时间显示“未提供”；额度查询失败不影响套餐结果，保留并标明上次额度。刷新时间已过会标记“待更新”，需重新查询以获取实际额度。套餐查询失败时保留并标明上次套餐结果。

Token 和查询结果保存到本地数据库，重启后保留。重新导入凭证或确认换绑邮箱后清除旧查询结果；退出全部设备后重置 Token 验证状态。

## 换绑邮箱

点击账号行的“换绑邮箱”，输入新邮箱，点击“发送验证码”。任务会使用账号密码和当前 2FA 密钥重新验证身份，检查换绑资格，再向新邮箱发送验证码。出现“等待邮箱验证码”后，点击“输入邮箱验证码”填写；页面会注明收件邮箱，区分登录验证与新邮箱验证。验证码错误最多可重新输入 3 次；等待期间可取消换绑。

只有服务端确认换绑成功后，才会更新本地邮箱并清空旧 Token；账号 ID、密码、2FA 密钥和代理保留。OpenAI 会退出全部设备，后续使用新邮箱登录。如果确认请求超时或程序在验证期间重启，会保留原邮箱并显示“核对换绑”：使用新邮箱登录，匹配原账号 ID 后才更新本地记录，不重复发送确认请求。结果未确认时不能修改 2FA 或覆盖导入凭证；目标邮箱会保留占位，避免本地重复导入和并发冲突。

新邮箱不能已关联其他 OpenAI 账号。组织、SSO 或其他不符合条件的账号会由服务端拒绝；新账号、频次限制和敏感操作冷却期会显示对应提示。规则见 [OpenAI 官方说明](https://help.openai.com/en/articles/4936827)。接口与参数依据 ChatGPT 账号设置公开脚本核对，自动化测试使用模拟远端服务；实际账号换绑需要用户接收并填写验证码。

## 修改后退出全部设备

修改 2FA 后自动调用 `POST /backend-api/accounts/logout_all`，使用本次登录的同一会话执行。先保存已激活的新密钥，再退出设备；退出请求成功后清空本地旧 Token。后续操作通过密码和新密钥重新登录。

账号列表和 2FA 日志分别显示修改结果与退出设备结果。退出失败不会撤销或丢失已保存的新密钥；响应超时会标记结果未确认，不自动重发。可点击该账号的“重试退出设备”，重新登录后只执行退出，不再次关闭 / 开启 2FA。

恢复此前中断的修改任务，完成新密钥激活后仍会自动退出设备。单独开启 2FA 的任务不自动退出。

## OAuth 协议授权与 Sub2API / CPA 导出

1. 点击账号邮箱下方的“OAuth 授权”，或勾选账号后点击“批量 OAuth 授权”。后台使用已保存的邮箱、密码和当前 2FA 密钥执行完整 HTTP 协议授权。
2. 后台自动建立 Auth 会话、提交邮箱、验证密码 / TOTP、选择工作区、捕获回调并换取 Token。服务端额外要求邮箱验证时，任务显示“等待邮箱验证码”，在该账号行点击“输入邮箱验证码”继续。
3. 账号显示“已授权”后，勾选一个或多个账号，在“导出格式”中选择 **Sub2API** 或 **CPA**，点击“导出 OAuth 凭证”。

Sub2API 下载 `sub2api-accounts.json`，结构为 `sub2api-data` v1，包含 `platform=openai`、`type=oauth` 和 `credentials`，导出时可通过“包含代理”选择是否附带账号已保存的代理，默认勾选；取消勾选后 `proxies` 为空且账号不包含 `proxy_key`。勾选时：`proxies` 包含协议、地址、端口和代理用户名 / 密码，账号通过 `proxy_key` 关联代理，相同代理自动去重。未保存代理的账号不附加代理。支持 HTTP、HTTPS、SOCKS5 和 SOCKS5H；Sub2API 不支持 SOCKS4 / SOCKS4A，此类账号可取消“包含代理”后导出，或先修改代理配置。可从 Sub2API 账号数据导入入口同时导入账号和代理。CPA 单账号下载 `type=codex` 的认证 JSON；多账号下载 `cpa-auth-files.zip`，解压后将认证文件上传至 CLIProxyAPI。

授权全程使用同一个 HTTP 会话和代理，线路优先级为“本次强制直连 → 本次代理 → 账号代理 → 代理池 → 直连”。使用 Codex 官方客户端、PKCE S256 和随机 state，后台自动校验回调地址和 state，捕获回调后直接换取凭证，不连接本地 1455 端口。授权码只交换一次，失败时保留先前保存的 OAuth 凭证。任务开始后账号进入忙碌状态，阻止重复授权、删除、覆盖导入和修改代理。

此功能使用协议请求，不启动授权浏览器、不要求粘贴回调地址。需要额外邮箱验证码时在管理页面提交。遇到手机号验证时，账号行显示“输入手机号”：填写包含国家区号的国际手机号（例如 `14155552671` 或 `+14155552671`，未填写 `+` 时会自动补齐），发送短信后点击“输入短信验证码”，提交 6 位数字验证码继续完成 OAuth 授权。号码不可用或短信码错误时可重新输入；发送短信返回 `HTTP 403 / phone_max_usage_exceeded` 时，当前任务显示“重新输入手机号”，更换号码后继续原授权会话，无需重新登录。号码和短信验证码各最多提交 3 次；等待输入期间可点击“取消授权”，关闭输入框可稍后继续填写。等待超时或服务重启后需重新授权。手机号和短信验证码不写入数据库或任务日志；请求超时等结果未知的情况不会自动重发短信或重复验证。批量授权时分别在各账号行输入，验证使用原任务的会话和代理。

此入口仅处理 OAuth 返回的手机号验证步骤。补全资料或组织选择等尚未支持的步骤会显示具体失败提示。授权不会修改 2FA 或触发退出设备。

短信接口失败时会显示 HTTP 状态、响应类型及服务端返回的错误码和请求 ID（如有），不记录响应正文、手机号或验证码。仅凭 HTTP 403 无法区分手机号限制、会话校验或代理出口风控；只有响应明确包含 Cloudflare challenge 标记时才提示 Cloudflare 验证拦截。失败后不会自动重发短信。

导出文件包含 Access / Refresh / ID Token，Sub2API 文件在勾选“包含代理”时还包含账号已保存的代理配置及代理认证信息；不包含 ChatGPT 密码或 2FA 密钥。CPA 文件只包含 OAuth 认证信息，代理需在目标平台配置。OAuth 凭证独立保存；成功换绑邮箱或确认退出全部设备后会清除本地旧 OAuth 凭证，需要重新授权。过期凭证需重新授权后导出。

## 定时检查 ChatGPT Token

在页面「定时检查 Token」中勾选「开启定时检查」，填写每隔多少分钟检查一次，再点击「保存设置」。间隔可自定义为 **1–1440 分钟**，默认 30 分钟；功能默认关闭。开关和间隔保存在本地数据库，服务重启后继续生效。调度在服务端运行，关闭浏览器后仍会检查，服务停止期间不执行。

定时检查针对账号已保存的 ChatGPT 查活 Token。首次失败后再重试两次，共最多检查三次，任意一次成功即判为有效；重试期间可停止任务。重试后确认 Token 失效（HTTP 401 或账号身份不匹配）时，自动使用现有“查活”流程，以密码和当前 2FA 重新登录，保存并验证新 Token。恢复成功归类为存活，自动查活或新 Token 验证失败后才归类到“Token 失效”；新 Token 的验证也最多尝试三次，每轮最多自动登录一次。需要额外邮箱验证码时在页面提交。仅网络异常、403、429 等无法确认失效的情况在三次失败后仍显示“未确认”，保留原 Token。此流程不检查 OAuth 导出凭证，也不修改 2FA。结果和最近定时检查时间显示在“存活状态”列，上方显示下次执行时间。

未保存 Token、正在执行任务、有待恢复 2FA 或待核对邮箱换绑的账号会跳过；忙碌或队列已满的账号空闲后会自动补查。检查与其他任务共用账号代理和任务队列，不会重复检查同一个正在执行的账号。定时检查可通过「停止任务」中断；关闭定时检查开关可停止后续调度，已提交的任务可单独停止。

## 停止当前任务

账号排队、执行或等待邮箱 / 手机号 / 短信验证码时，点击该账号下方的“停止任务”。停止只作用于该账号的当前任务。排队任务直接取消；执行中的任务显示“停止中”，等待当前请求返回或超时后停止后续步骤，并释放账号占用。

已保存的凭证和 2FA 恢复材料会保留，停止后可重新发起任务；有待恢复密钥时使用“恢复”。2FA 已激活但尚未退出设备时，可单独重试退出设备。已经提交的远端修改无法撤回：若邮箱换绑结果未知，仍需先“核对换绑”；若停止请求到达前远端操作已确认完成，则保留实际完成结果。

## 代理与 HTTP 客户端

每个账号可点击所在行的“设置代理”单独保存代理。保存、测试和实际任务统一支持以下格式，简写默认使用 HTTP：

```text
127.0.0.1:7897
proxy.example.com:8080:用户名:密码
用户名:密码:proxy.example.com:8080
http://用户名:密码@proxy.example.com:8080
socks5h://用户名:密码@proxy.example.com:1080
```

简写中的特殊认证字符会自动编码。完整 URL 中的特殊字符请使用百分号编码；支持带方括号的 IPv6。保留显式选择的 `socks5`（本地解析 DNS）与 `socks5h`（代理端解析 DNS）区别。推荐跨地区代理使用 `socks5h://`。

线路优先级：本次强制直连 → 本次代理 → 账号保存的代理 → 独立代理池 → 直连。代理池每个任务选择一次，任务内登录、修改 2FA、退出设备、换绑邮箱使用同一会话和线路。无效配置或连接失败会报错，不会静默改成直连。系统的 `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` 不覆盖上述选择。

代理保存到本地数据库，重启后保留，重新导入账号保留已有代理。账号代理清空后使用代理池，未配置代理池则直连；勾选“本次强制直连”会跳过代理池和上游。

与原项目相同，支持代理池和本地上游 → 目标代理 → ChatGPT 的代理链。在本项目 `.env` 配置，重启后生效：

```dotenv
PROXY_POOL='["socks5h://proxy.example.com:1080", "http://proxy.example.com:8080"]'
PROXY_POOL_UPSTREAM_PROXY="http://127.0.0.1:7897"
```

默认代理池为空、上游为空。上游为空时直接连接目标代理；配置上游后，账号代理、临时代理、代理池和“测试代理”统一使用该上游。上游链支持 HTTP / SOCKS5 / SOCKS5H；HTTPS、SOCKS4 / SOCKS4A 可独立使用，不支持串入上游链时会直接报错。只读取独立项目自己的配置，不读取原项目 `.env`。

代理测试使用 ChatGPT 的 trace 接口确认出口 IP。握手错误会区分认证、DNS、超时及 SOCKS 连接失败，日志中记录脱敏的目标代理和传输代理。代理链在任务结束、测试结束或初始化失败时自动关闭。

默认使用 `curl_cffi`，可选 `wreq`：

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-wreq.txt
```

在本项目 `.env` 设置 `PROTOCOL_HTTP_CLIENT=wreq`，重启生效。浏览器协议由 `CURL_CFFI_IMPERSONATE` / `WREQ_EMULATION` 指定，默认 `chrome146`，需受已安装版本支持。

## 数据与目录

- `app.py`：WebUI / API 入口，三字段文本导入。
- `service.py`：有界队列、查活登录与 2FA 修改衔接、持久化检查点。
- `storage.py`：独立 SQLite 数据存储。
- `oauth_service.py`、`protocol/codex_oauth.py`：OAuth 协议登录、PKCE 和授权码交换。
- `oauth_export.py`：Sub2API 数据文件与 CPA JSON / ZIP 导出。
- `protocol/liveness.py`：从原项目查活模块提取的登录顺序、重试与 Token 获取。
- `protocol/chatgpt_auth.py`、`protocol/login_steps.py`：NextAuth、密码、TOTP 请求。
- `protocol/twofa.py`：关闭、申请、激活和恢复 TOTP。
- `protocol/email_change.py`：邮箱换绑资格、发送验证码和确认换绑。
- `settings/`、`sentinel/`：独立配置与 Node.js SDK 资源。
- `static/`：Web 界面、样式和图标。
- `tests/`：本地回归测试。
- `data/twofa.sqlite3`：账号数据库；`data/logs/`：账号任务日志，每次任务开始时清空该账号的旧日志，只保留本次过程。

数据库与导出文件包含密码、Token 和密钥，应妥善保存。运行时数据、缓存、私有配置与虚拟环境均已被 Git 忽略。没有复制原项目的账号或数据库。数据目录可通过 `TWOFA_DATA_DIR` 设置为绝对路径。

## API

无需访问口令，POST 请求使用 JSON。

| 接口 | 用途 |
| --- | --- |
| `GET /api/accounts` | 邮箱、密码、2FA 状态与队列概况，不返回 Token 和密钥原文 |
| `POST /api/accounts/import` | 接受 `{"text":"邮箱----密码----2FA密钥"}`，字段分隔符支持 `----`、`---`、`--` 或 `\|`，多行用换行分隔，可混用不同格式 |
| `POST /api/accounts/delete` | `{"account_ids":[1,2]}`，删除本地账号与日志，返回 `{"deleted":[1,2]}`；最多 5000 项，账号不存在或执行中时整批拒绝 |
| `POST /api/tasks` | `{"account_ids":[1,2],"mode":"reset"}`，恢复使用 `setup`，单独退出设备使用 `logout`，查活使用 `liveness`，查套餐使用 `subscription` |
| `POST /api/accounts/<id>/otp` | `{"code":"123456"}`，提交额外邮箱验证码 |
| `POST /api/accounts/<id>/email` | `{"new_email":"new@example.com","proxy":null}`，发起换绑或核对未确认的换绑；代理可省略 |
| `POST /api/accounts/<id>/email/cancel` | 取消正在等待验证码的邮箱换绑任务 |
| `GET /api/accounts/<id>/proxy` | 获取该账号保存的代理地址 |
| `POST /api/accounts/<id>/proxy` | `{"proxy":"http://127.0.0.1:7890"}`，保存独立代理；空字符串清空，回退代理池或直连，执行中拒绝修改 |
| `GET /api/accounts/<id>/log` | 最近 64 KB 日志 |
| `GET /api/accounts/<id>/credentials` | 查看账号凭证与恢复材料 |
| `GET /api/accounts/<id>/totp-code` | 当前 6 位动态验证码及过期时间，修改中不可查看 |
| `POST /api/accounts/export` | `{"account_ids":[1,2]}`，导出 JSON 凭证备份 |
| `POST /api/accounts/<id>/oauth/start` | `{}` 或 `{"proxy":"..."}`，提交单账号协议授权任务，返回 202；空字符串代理强制直连 |
| `POST /api/accounts/oauth/export` | `{"account_ids":[1,2],"format":"sub2api","include_proxy":true}` 或 `"cpa"`，下载 JSON 或 ZIP；`include_proxy` 为可选布尔值，默认 `true`，设为 `false` 时 Sub2API 不附带代理；所选账号需全部有有效授权 |
| `POST /api/accounts/<id>/oauth/phone` | 当前等待步骤提交 `{"kind":"phone","value":"+14155552671","request_id":"当前 otp_request_id"}`；短信步骤使用 `kind=sms` 和 6 位数字 `value` |
| `POST /api/accounts/<id>/oauth/phone/cancel` | `{"request_id":"当前 otp_request_id"}`，取消等待手机号或短信验证码的授权任务 |
| `POST /api/accounts/<id>/stop` | `{"run_id":"当前 run_id"}`，停止此账号当前任务，返回 HTTP 202；从账号列表读取当前 `run_id` 和 `stop_requested`，旧任务标识不能停止新任务 |
| `GET /api/token-monitor` | 定时检查设置、下次执行时间和可检查账号数 |
| `POST /api/token-monitor` | `{"enabled":true,"interval_minutes":30}`，设置开关和自定义检查间隔（1–1440 分钟） |

任务可选 `proxy`，空字符串强制直连。

## 验证

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
node --check static/app.js
```

可选浏览器检查：安装 Playwright 且本机已有 Chrome 后，执行 `python -m tests.browser_smoke`。

查活与套餐页面检查：`python -m tests.browser_account_check_smoke`，使用模拟 HTTP 响应验证单个 / 批量查询、失效重登、当前订阅、多工作区、失败保留上次结果和手机布局。

OAuth 页面检查使用模拟完整 Auth HTTP 接口，可执行 `python -m tests.browser_oauth_smoke`。测试覆盖协议密码 / TOTP / 邮箱验证码、工作区、自动回调、PKCE / state、错误账号、代理选择、单账号 / 批量任务与 Sub2API / CPA 下载；验证页面不会打开授权弹窗或跳转至官方登录页。未使用真实账号执行 OAuth 授权或向目标平台上传凭证。

测试覆盖查活登录完整请求顺序、TOTP 验证、Token 获取、同会话直接关闭 / 开启、新密钥保存后退出设备、退出失败 / 超时与单独重试、激活前持久化、中断恢复、导入校验、队列及脱离原项目运行。验证使用模拟 HTTP 响应，未使用真实账号修改远端 2FA。远端接口变化或额外交互验证可能导致任务失败，详见页面状态和日志。

## 来源与许可

原项目：<https://github.com/myfanhua/turb-gpt-free-register>，其上游为 <https://github.com/xiaoguzuiniu/gpt-free-register>。基于本地提交 `105ffd3afb3ba14536481d6403aa73775ea41d01` 及拆分时已有的工作区修改提取，保留 MIT 许可证，见 [LICENSE](../LICENSE)。
