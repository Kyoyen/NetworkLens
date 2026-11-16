# 网络观察 · Network Lens

在网络不稳定时检查故障、保存网络状态和日志的本地工具。Mac 图形窗口与终端界面使用同一套只读采集模块，不依赖 Agent、AI 服务、在线字体或第三方 Python 包。

## 直接使用

- 图形版：从 [私有仓库 Releases](https://github.com/Kyoyen/NetworkLens/releases/latest) 下载 DMG，将 `网络观察.app` 拖入“应用程序”后打开。也提供 ZIP 包。**下载版内置 Python，无需安装 Python、依赖或编译工具。**
- 终端版：在 App 的“检查”菜单选择“打开终端版”，或双击下载包里的 `网络观察-终端.command`；同样无需外部 Python。按 **C** 检查，**M** 开始/停止观察，**N** 记下现场现象，**E** 导出，**H** 查看历史、**L** 返回实时，**1–8** 切换页面（第 8 页查看代理状态），**/** 搜索帮助，**[ / ]** 切换排查问题，**S** 复制搜索词，**P/A** 预览确认后复制问题描述／Agent 提示词，**Q** 退出。
- 源码开发：在完整源码目录中运行 `python3 -m netlens tui` 或 `python3 -m netlens gui`，仅此方式需要自行准备 Python。

下载包适用于 macOS 14+，包含 Apple Silicon 和 Intel 两种架构；Apple Silicon 已实测，Intel 实机及旧版 macOS 尚未实测。当前版本为 ad-hoc 签名，**未经过 Apple Developer ID 签名与公证**。首次打开可能被 macOS 拦截，按 [Apple 的官方说明](https://support.apple.com/102445) 在“系统设置 → 隐私与安全”确认“仍要打开”；不要关闭 Gatekeeper。私有仓库附件需要登录有访问权限的 GitHub 账号。

第一次使用先确认首页列出的网站，再点击“开始检查”。结果页按“已观察到什么、意味着什么、具体怎么做、怎样判断结果”给出建议。页面不要求先导出才能排查。进入“持续观察”页后选择 15/30/60 秒的采样间隔和 5/10/30/60 分钟的观察时长，正常使用发生故障的 App，在异常或切换网络时添加备注，然后停止观察并导出求助包。当前已发出的检查会在自身时限内结束。

“检查记录”提供可搜索的时间列表，显示检查类型、次数、最后一次结果及本段需查看的检查次数；选择一条后可查看该时段并导出。帮助页支持标题、正文和常见说法搜索、分类筛选与清除搜索；⌘F 在帮助页查找，记录页使用 ⌘F 查找记录；其他页面按 ⌘F 查找当前记录的原始信息。搜索记录也会匹配备注和早期故障。检查完成后进入“搜索与求助”，按实际检查结果生成不带网址和个人标识的搜索关键词，以及可复制的问题描述。全部帮助保存在本机，断网也能查看。

## 它记录什么

系统 HTTP/HTTPS/SOCKS/PAC 代理配置、工具进程继承的代理环境变量、系统 VPN 服务、物理/隧道接口与地址、IPv4/IPv6 路由、系统 DNS 与逐域名解析、可见代理进程及 TCP 监听端口、网站请求的 DNS/TCP/TLS/HTTP 时间与错误。可选采集最近五分钟的 `configd`、`mDNSResponder`、`neagent`、`nesessionmanager` 系统日志。

每轮比较接口地址、代理、DNS、路由、VPN 状态、监听地址和探测状态，记录首次观察到变化的时间。支持人工备注、历史查看、独立 Markdown/HTML 报告及 ZIP 求助包。HTML 报告没有外部资源，在手机或另一台电脑上也可离线打开。

## 怎样理解结果

每个网站使用独立 curl GET 请求，不带浏览器登录状态，不自动跟随跳转；连接时限 3 秒、总时限 6 秒、页面接收上限 1 MiB。HTTP 200 配合 curl 28，表示已收到成功状态码，但网页内容未在工具时限内下载完；达到 1 MiB 上限属于工具限制。3xx 只验证最初地址，最终页面未检查。

- 网站检查通过只覆盖本轮所选网址和请求，不能证明 App 登录、上传、长连接等业务功能正常。
- “未额外指定代理”会明确清除 curl 的代理环境和用户配置，但仍受系统 TUN/VPN、按进程代理和路由影响。
- 系统代理关闭与 Stash/VPN 已连接可以一起出现。`utun` 是隧道线索，具体流量还受更细的路由与应用设置影响。
- `198.18.0.0/15` 地址可能来自代理 Fake-IP。系统解析查到地址也可能来自缓存。
- HTTP 401/403/429/5xx 分别需要结合认证、访问策略、限流或服务端状态判断，不能直接等同断网。
- 权限不足、超时、命令缺失、输出截断均显示限制；不会自动获取管理员权限或关闭 TLS 校验。

支持的代理软件通过本机只读接口读取模式、策略组当前选择与连接命中规则；从已知本机偏好读取控制认证仅供接口使用，不进入记录。未取得的信息明确显示原因及手动查看方法。订阅、节点服务器配置与请求内容不采集。PAC 仅记录状态，不下载执行。显式代理对照只接受用户确认的本机 HTTP 或 SOCKS5h 端口，自动选一个系统本机代理；没有已知端口时跳过，不猜测端口协议。

## 数据与分享

数据目录：`~/Library/Application Support/NetworkLens/`。每次完成检查立刻写入 `sessions/*.jsonl`；`exports/` 保存报告。文件夹权限为当前用户可访问。没有自动上传和自动清理。

本机“原始信息”与分享资料分开处理：本机原文包含网络地址、域名、设备信息和日志，不宜直接截图或发送 `sessions` 目录。“搜索与求助”默认隐藏域名、网址路径、IP、MAC、设备标识、邮箱与用户目录，排除原始命令输出和手写备注，保留各次检查的结构化结果及其关联。

分享流程：

1. 选择当前或历史记录，在“搜索与求助”补充现象（选填），生成预览。输入时不要粘贴密码、验证码、API 密钥、Cookie、代理订阅链接。
2. 自己查资料：复制“搜索关键词”粘贴到搜索引擎；需要说明情况时，核对后一键复制“问题描述”。
3. 请其他 Agent 协助：核对分享预览，确认后保存 ZIP，把 ZIP 与“Agent 接手提示词”一同交给对方。导出成功仅表示文件保存在本机，不会自动发给任何服务。
4. ZIP 中先打开 `report.html` 核对内容，让接手 Agent 先读 `交给Agent.md`。对方无法收 ZIP 时，可发送问题描述和网页／文字报告。

“保留域名”“包含备注”“包含原始输出”均需主动选择。公司域名可能标识组织或内部服务；备注可能含人名、客户、报错内容；原始输出可能暴露设备、运行软件和网络拓扑。发给在线 AI 也属于对外分享。自动清理可以识别常见格式，无法识别所有自由文本中的私密内容，保存前必须人工核对实际预览。

预览固定为生成时那段记录；持续观察新增结果不会悄悄加入已核对的包。修改选项、现象或所选记录后需重新生成并确认，预览 15 分钟后过期。

ZIP 包包含：`搜索关键词.txt`、`问题描述.txt`、`交给Agent.md`、`分享内容说明.json`、`report.html`、`求助报告.md`、`evidence.json`、`先读我.txt`。`evidence.json` 保留全部轮次中**所选分享范围内**的数据；是否包含原始输出和备注以分享内容说明为准。Agent 接手说明交代检查范围、未取得的信息、错误含义、阅读顺序、排查要求和恢复方法。
工具关闭、电脑睡眠或采样间隔内可能存在观察空档。退出会停止安排新检查，已有采样仍可从历史中读取；极端崩溃时跳过不完整的最后一条 JSON 行并提示。它不是后台常驻服务；需要观察时保持工具运行。

## 运行与开发

仅开发和重新构建需要 macOS、Python 3.10+。业务源码使用 Python 标准库和系统网络命令。打包另需 `macos/requirements-build.txt` 中的 PyInstaller 和 Xcode Command Line Tools；前端回归测试需 Node.js。通用版构建需 python.org 的 universal2 Python 及同架构运行库，本轮使用 Python 3.13.5、PyInstaller 6.16.0。

App 壳使用系统 Cocoa/WebKit，内置冻结的 Python 后端、标准库和动态库，通过 App 内的相对路径启动。GUI 与 TUI 共用该后端，脱离源码目录仍可运行。离线 HTML 报告可在其他设备上直接打开。

```sh
git clone https://github.com/Kyoyen/NetworkLens.git
cd NetworkLens
python3 --version          # 需要 3.10 或以上
python3 -m netlens gui       # 浏览器备用界面
python3 -m netlens tui       # 终端界面
python3 -m netlens collect   # 一次检查并导出 ZIP
python3 -m netlens collect --target https://www.apple.com/ --proxy http://127.0.0.1:7890
python3 -m netlens export --session 记录编号 --format html
python3 -B -m unittest discover -s tests -v
node --check netlens/web/app.js
node tests/test_web.js
python3 -m pip install -r macos/requirements-build.txt  # 仅构建机需要
python3 macos/build.py       # 构建通用 App、DMG、ZIP，各子命令均有时限
python3 macos/smoke_test.py "$HOME/Library/Caches/NetworkLensBuild/NetworkLens-0.4.0-universal2.app"
```

构建输出位于 `~/Library/Caches/NetworkLensBuild/`，包括 App、DMG、ZIP 和 SHA-256 校验文件。使用 `--output` 指定独立目录；已有同版本 App 时会停止，避免覆盖正在使用的文件。可用 `--arch arm64` 或 `--arch x86_64` 构建单架构版本。更新时先退出旧版再替换 App，历史数据留在用户 Library 目录。源码仓库不包含实际网络记录、导出包、临时截图或 Agent 评议原始响应；二进制通过 Release 附件分发。

当前设置仅本次打开期间有效。旧记录中的原始变化日志保留当时文字，新采集的变化使用当前说明格式。

目录：`collector.py` 只读采集；`diagnosis.py` 基于证据解释与排查步骤；`manager.py` 调度/历史落盘；`report.py` 脱敏/导出；`server.py` 回环接口；`tui.py` 终端；`web/` 图形界面；`macos/` App 壳与构建。所有脚本均不执行 shell 拼接命令。

本地 GUI 服务仅监听 `127.0.0.1` 随机端口；使用随机会话凭证、Host/Origin 校验和固定 API，不能读取任意本地文件或运行任意命令。应用内保留 TLS 验证。启动失败说明保存在数据目录的 `launcher.log`。

实现参考：[curl 官方参数文档](https://curl.se/docs/manpage.html)、[Python http.server 安全说明](https://docs.python.org/3/library/http.server.html#security-considerations)。本地服务只用于此应用回环访问，不作为公网服务部署。

## 代理软件状态

Stash 适配读取本机控制接口的模式、策略组当前选择和连接命中规则/代理链；Clash Verge Rev 在可发现受支持的本机 HTTP 控制器时读取。接口未启用、认证不可读或版本不支持时，页面会显示具体原因和手动补充方法。工具不会开启远程访问，也不会切换节点或修改模式。

策略组选择与实际连接使用的出口分别展示。连接记录仅是采集时的快照，短连接可能遗漏。连接明细可能透露访问历史，默认不随求助包分享；需要时勾选后核对预览。控制接口密钥不进入检查记录或报告。

## TUI 实测

第 8 页查看代理状态，G 查看策略组当前选择，V 查看实际连接规则及链。第 7 页使用 D/O/X/K 调整域名、备注、原始输出和连接明细，I 补充问题；更改后按 R 重新生成预览。

2026-11-16 已在真实 macOS PTY 中完成 16 帧操作记录：真实网络/Stash采集、代理选择和命中记录、预览失效、取消无文件、确认导出、历史、窄窗恢复及退出。验证恢复了终端回显与规范输入；此项验证没有覆盖 Terminal.app 图形窗口。离线脱敏操作记录保留在本机 `.longrun/tui-real-20261116-verified/TUI实机录制.html`，该目录中的 `private-data` 不用于分享。
