"""Offline, dependency-free terminal interface for Network Lens.

The manager owns collection, persistence and exports.  No network commands or
configuration changes are performed by this view.
"""
from __future__ import annotations

import curses
import locale
import math
import re
import unicodedata
from typing import Any
from urllib.parse import urlsplit


DEFAULT_OPTIONS = {
    "targets": ["https://www.apple.com/", "https://www.baidu.com/", "https://chatgpt.com/"],
    "extra_proxy": "", "interval": 30, "duration": 600, "include_logs": False,
}
LEVEL_NAMES = {"ok": "完成", "warn": "需留意", "error": "异常", "unknown": "未确定"}


def tui_text(value: Any) -> str:
    """Translate only this tool's GUI instructions; leave other apps untouched."""
    text = str(value or "")
    text = re.sub(r"打开侧栏「持续观察」(?:[，、]?\s*(?:并)?(?:开始观察|开始记录))?", "按 M 开始持续观察", text)
    text = re.sub(r"(?:打开|在|查看)?侧栏「原始信息」(?:查看)?", "按 2 查看原始信息", text)
    text = text.replace("打开「当前检查」", "按 1 回到概览")
    text = re.sub(r"(?:点击|再点|点)「再次检查」", "按 C 再次检查", text)
    text = re.sub(r"(?:点击|点)「开始检查」", "按 C 开始检查", text)
    text = text.replace("打开「检查设置」", "按 4 打开检查设置")
    text = text.replace("「检查设置」", "设置页（按 4）")
    text = text.replace("填写现象", "按 N 记录现象")
    return text


def history_label(item: dict[str, Any]) -> tuple[str, str]:
    """Two human-readable lines: session context, then its actual conclusion."""
    started = str(item.get("started") or "时间未记录").replace("T", " ")[:19]
    kind = "持续观察" if item.get("kind") == "observation" else "手动检查"
    attention = item.get("attention_count", 0)
    context = f"{started} · {kind} · {item.get('count', 0)} 次 · {attention} 次需查看"
    headline = item.get("headline") or (item.get("summary") or {}).get("title") or "尚无完成的检查"
    return context, str(headline)


def clean(value: Any) -> str:
    """Remove terminal control sequences while retaining ordinary newlines."""
    return "".join(c for c in str(value) if c in "\n\t" or unicodedata.category(c)[0] != "C").replace("\t", "    ")


def width(text: str) -> int:
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def crop(text: str, limit: int) -> str:
    result = ""
    used = 0
    for c in clean(text).replace("\n", " "):
        size = width(c)
        if used + size > max(0, limit):
            break
        result += c
        used += size
    return result


def wrap(text: Any, limit: int) -> list[str]:
    lines: list[str] = []
    limit = max(1, limit)
    for paragraph in clean(text).split("\n"):
        row, used = "", 0
        for c in paragraph:
            size = width(c)
            if used + size > limit and row:
                lines.append(row)
                row, used = "", 0
            row += c
            used += size
        lines.append(row)
    return lines


def clock(value: Any) -> str:
    text = str(value or "")
    return text[11:19] if "T" in text and len(text) >= 19 else text


HELP = [
    ("先做一次检查", "按 C 开始，通常需要几秒到二十秒。工具会读取这台 Mac 的网络设置，并访问检查设置中的网址。检查结果显示网页能否下载、失败在哪一步；登录、聊天、上传等功能请回到原来的应用中重试。检查不会修改网络设置，等待期间可以查看上次结果。"),
    ("观察一个时段", "按 M 开始，每 30 秒检查一次，默认持续 10 分钟。按 4 可调整频率和时长；观察期间按 M 停止。当前正在进行的检查可能要等到超时后才结束。"),
    ("记下你做过的操作", "按 N，输入例如‘11:20 切换到手机热点’。把真实操作与自动记录的变化放在同一时间线上，能帮助判断异常从哪里开始。"),
    ("带到另一台设备求助", "按 E 导出当前会话的脱敏 ZIP。屏幕会显示保存路径。可通过 AirDrop、U 盘或其他方式转移；导出本身不会上传。发送前仍应查看报告，确认没有不希望公开的内容。"),
    ("查看以前的记录", "按 H 打开历史记录，上下键选择、Enter 查看。历史模式显示这段记录的最后一次检查及已记录的变化；按 E 导出整段记录的全部检查。按 L 返回实时；按 C 也会返回实时并发起新检查。历史查看不会停止后台观察。"),
    ("网络接口", "Wi-Fi、以太网和 VPN 都会建立接口。en0 等通常是物理接口，utun 是虚拟隧道。接口存在或处于 active 状态，不等于已经能访问互联网。"),
    ("路由与 TUN", "路由告诉系统从哪里发出数据。默认路由经过 utun 时，关闭系统代理开关后，流量仍可能进入 VPN 或代理隧道。‘未指定代理’测试也不能绕过操作系统的隧道。"),
    ("系统代理、环境变量与 PAC", "系统代理是 macOS 提供给应用的配置，部分应用会忽略它。HTTP_PROXY 等变量只代表当前启动进程继承的环境。PAC 是自动选代理的脚本；本工具未运行 PAC 规则。要查看某个网站实际使用哪个代理，请打开代理软件的连接日志。"),
    ("DNS", "DNS 解析是把网址中的域名转换为 IP 地址。解析失败可能来自 DNS 服务、隧道规则或目标域名本身。配置里存在 DNS 地址，只证明设置存在，不能证明它可用。"),
    ("HTTP 401 / 403 / 429", "收到这些状态码说明至少拿到了 HTTP 响应。401 常与身份验证有关，403 可能是访问规则、地区限制或安全挑战，429 常与限流有关。仅凭状态码无法确认具体原因或业务是否可用。"),
    ("超时、拒绝连接与 TLS", "超时可能发生在解析、连接、代理握手或服务器处理阶段；查看证据中的 curl 输出进一步区分。拒绝连接常表示端口未监听或主动拒绝。TLS 错误可能涉及证书、时间或中间网络设备；不要通过关闭证书校验来证明网络正常。"),
    ("权限不足、命令缺失或输出截断", "某些 macOS 日志需要额外权限，工具会记录读取失败。没有读到日志不能推断系统没有异常。超时与截断意味着证据不完整；本工具不会自动申请管理员权限。"),
    ("如何搜索", "在证据页找到错误代码或关键词，组合‘macOS + 应用名 + 错误原文’搜索。求助时附上故障发生时间、当时做的操作、影响的应用，以及导出的报告。避免先据一个检查结果修改多项设置。"),
    ("数据与退出", "采集结果会保存在本机数据目录。无需 Agent 或互联网即可打开界面、查看已有记录并导出。Q 退出会结束本界面开启的观察；关闭前可先导出。界面切换不会停止正在进行的采集。"),
]


class TerminalUI:
    def __init__(self, screen: Any, manager: Any):
        self.screen, self.manager = screen, manager
        self.page, self.offset, self.setting = 1, 0, 0
        self.options = dict(DEFAULT_OPTIONS, targets=list(DEFAULT_OPTIONS["targets"]))
        self.notice = "按 C 做一次检查；按 3 查看说明。"
        self.running = True
        self.history_id: str | None = None
        self.history_data: dict[str, Any] = {}
        self.history_meta: dict[str, Any] = {}
        self.issue_index = 0
        self.help_query = ""

    def put(self, y: int, x: int, text: Any, attr: int = 0):
        h, w = self.screen.getmaxyx()
        if 0 <= y < h and 0 <= x < w:
            try:
                self.screen.addstr(y, x, crop(str(text), max(0, w - x - 1)), attr)
            except curses.error:
                pass  # A concurrent terminal resize can invalidate the bounds.

    def color(self, level: str) -> int:
        if not curses.has_colors():
            return curses.A_BOLD if level in ("error", "warn") else curses.A_NORMAL
        return curses.color_pair({"ok": 1, "warn": 2, "error": 3}.get(level, 4))

    def rows(self, state: dict[str, Any], columns: int) -> list[tuple[str, int]]:
        result: list[tuple[str, int]] = []

        def add(text: Any = "", level: str = "", bold: bool = False, raw: bool = False):
            result.extend((line, self.color(level) | (curses.A_BOLD if bold else 0)) for line in wrap(text if raw else tui_text(text), columns))

        def short(text: Any, level: str = "", bold: bool = False):
            text = tui_text(text).replace("\n", " ")
            add(crop(text, columns - 1) + "…" if width(text) > columns else text, level, bold)

        def steps(issue: dict[str, Any]):
            for index, step in enumerate(issue.get("steps", []), 1):
                add(f"{index}. {step.get('action', '')}")
                if step.get("expected"):
                    add("   看结果：" + step["expected"])

        samples = state.get("samples") or []
        sample = samples[-1] if samples else {}
        assessment = sample.get("assessment") or {}
        issues = assessment.get("issues") or []
        if self.page == 1:
            if not sample:
                add("还没有采集结果", bold=True)
                add("按 C 检查此刻的网络；按 M 连续观察十分钟。")
                add("先按 4 填写出问题的网址；按 H 查看以前的记录。")
                add("检查会访问所选站点，并在本机保存结果。")
            else:
                summary = sample.get("summary") or {}
                add(summary.get("title", "已完成采集"), summary.get("level", "unknown"), True)
                add(summary.get("detail", ""))
                add(f"最近检查 {clock(sample.get('timestamp'))} · 5 排查详情 · 2 配置与原始信息")
                add()
                for probe in sample.get("probes", []):
                    try:
                        host = urlsplit(probe.get("target", "")).hostname or probe.get("target", "")
                    except ValueError:
                        host = probe.get("target", "")
                    route = "本机代理" if probe.get("route") == "explicit_proxy" else "系统/VPN"
                    latency = probe.get("latency_ms")
                    timing = f" · {latency:.0f} ms" if isinstance(latency, (int, float)) else ""
                    code = f"HTTP {probe['http_code']}" if probe.get("http_code") else "无 HTTP 响应"
                    short(f"{host} · {route} · {LEVEL_NAMES.get(probe.get('status'), '未确定')} · {code}{timing}", probe.get("status", ""))
                if issues:
                    add()
                    add("现在可以做", bold=True)
                    if issues[0].get("title") != summary.get("title"):
                        add(issues[0].get("title", ""), issues[0].get("level", "unknown"))
                    steps(issues[0])
                    if len(issues) > 1:
                        add(f"另有 {len(issues) - 1} 项说明，按 5 逐项查看。")
                else:
                    add("按 C 再次检查；问题偶发时按 M 持续观察。")
            events = state.get("events") or []
            if events:
                add()
                add("最近 5 条动态 · 按 6 查看完整时间线", bold=True)
                for event in events[-5:]:
                    short(f"{clock(event.get('timestamp'))} {event.get('title', '')} · {event.get('detail', '')}")
        elif self.page == 2:
            add("配置与原始信息", bold=True)
            add("这里保留完整设置、请求结果和命令输出；按 1 返回概览。")
            add("本地数据目录：" + str(state.get("data_dir", "未提供")))
            if assessment.get("scope"):
                add("本次检查范围：" + assessment["scope"])
            for fact in sample.get("facts", []):
                add()
                add(f"{fact.get('label', '')}  {fact.get('value', '')}", fact.get("level", ""), True)
                add(fact.get("explanation", ""))
            for probe in sample.get("probes", []):
                add()
                add(probe.get("target", ""), bold=True)
                add(probe.get("label") or probe.get("route", ""))
                add(probe.get("detail", ""))
            # Legacy observations remain available for old records and details;
            # they are never repeated in the overview beside assessment issues.
            if sample.get("findings"):
                add()
                add("补充采集说明", bold=True)
            for finding in sample.get("findings", []):
                add(finding.get("title", "观察结果"), finding.get("level", "warn"), True)
                for label, key in (("依据", "evidence"), ("解释", "explanation"), ("下一步", "next_step"), ("搜索词", "search")):
                    if finding.get(key):
                        add(f"  {label}：{finding[key]}")
            for evidence in sample.get("evidence", []):
                add()
                add(f"{evidence.get('label', evidence.get('id', ''))} · {evidence.get('status', '')}", bold=True)
                command = evidence.get("command", "")
                add("命令：" + (" ".join(command) if isinstance(command, list) else str(command)), raw=True)
                if evidence.get("error"):
                    add("读取说明：" + str(evidence["error"]), "warn", raw=True)
                add(evidence.get("output") or "（无输出）", raw=True)
            if not sample:
                add("尚无证据。按 C 开始采集。")
        elif self.page == 3:
            add("使用说明 · / 查找 · 空查询显示全部", bold=True)
            query = self.help_query.casefold().strip()
            articles = [(title, text) for title, text in HELP if not query or query in (title + text).casefold()]
            if query:
                add(f"查找：{self.help_query} · {len(articles)} 条")
            if not articles:
                add("没有匹配内容。按 / 换一个词，例如 DNS、代理、超时；清空可查看全部。")
            for title, explanation in articles:
                add()
                add(title, bold=True)
                add(explanation)
        elif self.page == 4:
            add("检查设置", bold=True)
            add("上下键选择，Enter 修改。设置仅本次运行有效，影响下一次检查。")
            add()
            for index, (label, value) in enumerate(self.settings()):
                add(("> " if index == self.setting else "  ") + label + "：" + str(value), "ok" if index == self.setting else "", index == self.setting)
            add()
            add("常用间隔：15 / 30 / 60 秒；时长：300（5 分钟）/ 600（10 分钟）/ 1800（30 分钟）。")
            add("本机代理选填，例如 http://127.0.0.1:7890 或 socks5h://127.0.0.1:7891。只接受回环地址和端口，不填账户密码；空白时自动读取系统中可识别的本机代理。")
            add("系统日志默认关闭。打开后尝试读取最近 5 分钟的网络日志；可能因权限而缺失。导出后请检查再分享。")
            add("目标会收到检查请求；网址不能包含账户、查询参数或片段。耗时检查不会并发堆积。")
        elif self.page == 5:
            if not issues:
                add("暂无排查详情。按 C 开始检查；旧记录的补充说明在第 2 页。")
            else:
                self.issue_index = min(max(0, self.issue_index), len(issues) - 1)
                issue = issues[self.issue_index]
                add(f"排查详情 {self.issue_index + 1}/{len(issues)} · [ 上一项 · ] 下一项 · 1 返回概览", bold=True)
                add(issue.get("title", ""), issue.get("level", "unknown"), True)
                for label, key in (("观察到", "observed"), ("如何理解", "meaning")):
                    if issue.get(key):
                        add(label + "：" + issue[key])
                if issue.get("targets"):
                    add("涉及网址：" + "、".join(issue["targets"]))
                add()
                steps(issue)
                if issue.get("search_terms"):
                    add()
                    add("搜索关键词：" + issue["search_terms"])
                add("按 3 查看帮助，按 / 在帮助中查找。")
        elif self.page == 6:
            add("完整时间线 · 1 返回概览", bold=True)
            events = state.get("events") or []
            if not events:
                add("暂无动态。按 C 检查，或按 N 记录当前现象。")
            for event in events:
                add()
                add(f"{event.get('timestamp', '')}  {event.get('title', '')}", bold=True)
                add(event.get("detail", ""))
        return result

    def settings(self) -> list[tuple[str, str]]:
        targets = self.options["targets"] + [""] * 3
        return [(f"目标 {i + 1}", targets[i] or "（不检查）") for i in range(3)] + [
            ("本机代理", self.options["extra_proxy"] or "（自动识别）"),
            ("观察间隔（秒）", str(self.options["interval"])),
            ("观察时长（秒）", str(self.options["duration"])),
            ("最近 5 分钟系统日志", "开启" if self.options["include_logs"] else "关闭"),
        ]

    def draw(self, state: dict[str, Any]):
        self.screen.erase()
        h, w = self.screen.getmaxyx()
        if h < 12 or w < 44:
            self.put(0, 0, "Network Lens · 网络观察", curses.A_BOLD)
            self.put(2, 0, "请把终端放大到至少 44 列 × 12 行。")
            self.put(4, 0, "C 检查 · M 观察 · E 导出 · Q 退出")
            self.put(6, 0, self.notice)
            self.screen.refresh()
            return
        mode = "历史记录" if self.history_id else "实时"
        self.put(0, 2, "NETWORK LENS  /  网络观察 · " + mode, curses.A_BOLD)
        activity = "正在采集…" if state.get("busy") else "等待下一次检查" if state.get("monitoring") else "就绪"
        remaining = state.get("remaining")
        if state.get("monitoring") and isinstance(remaining, (float, int)):
            activity += f" · 观察剩余 {math.ceil(max(0, remaining))} 秒"
        if self.history_id:
            context, _ = history_label(self.history_meta)
            self.put(1, 2, "历史 · " + context, self.color("warn"))
            self.put(2, 2, "后台实时状态：" + activity + " · 按 L 返回实时")
        else:
            self.put(1, 2, activity + f" · 本次 {len(state.get('samples') or [])} 次记录", self.color("ok"))
            self.put(2, 2, "H 历史记录 · L 返回实时")
        self.put(3, 2, "1概览 2原始 3帮助 4设置 5排查 6动态", curses.A_BOLD)
        self.put(4, 2, "─" * max(0, w - 5))
        rows = self.rows(state, max(1, w - 5))
        capacity = max(1, h - 9)
        self.offset = min(max(0, self.offset), max(0, len(rows) - capacity))
        for y, (line, attr) in enumerate(rows[self.offset:self.offset + capacity], 5):
            self.put(y, 2, line, attr)
        error = state.get("error")
        self.put(h - 3, 2, "错误：" + str(error) if error else self.notice, self.color("error") if error else 0)
        self.put(h - 2, 2, "C 检查 · M 观察/停止 · E 导出 · N 标记 · Q 退出", curses.A_BOLD)
        self.put(h - 1, 2, f"H 历史 · L 实时 · ↑↓ 滚动 · PgUp/PgDn · {self.offset + 1}/{max(1, len(rows))}")
        self.screen.refresh()

    def prompt(self, title: str, initial: str = "") -> str | None:
        value = clean(initial).replace("\n", " ")
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        try:
            while True:
                h, w = self.screen.getmaxyx()
                y = max(0, h - 4)
                for row in range(y, h):
                    self.screen.move(row, 0)
                    self.screen.clrtoeol()
                self.put(y, 1 if w > 2 else 0, title, curses.A_BOLD)
                visible = value
                while visible and width(visible) > max(1, w - 4):
                    visible = visible[1:]
                self.put(min(y + 1, h - 1), 1 if w > 2 else 0, "> " + visible)
                self.put(min(y + 2, h - 1), 1 if w > 2 else 0, "Enter 保存 · Esc 取消 · Ctrl-U 清空")
                try:
                    self.screen.move(min(y + 1, h - 1), min(max(0, w - 1), 3 + width(visible)))
                except curses.error:
                    pass
                self.screen.refresh()
                try:
                    key = self.screen.get_wch()
                except curses.error:
                    continue
                if key in ("\n", "\r", curses.KEY_ENTER):
                    return value.strip()
                if key == "\x1b":
                    return None
                if key == "\x03":
                    raise KeyboardInterrupt
                if key in (curses.KEY_BACKSPACE, "\b", "\x7f"):
                    value = value[:-1]
                elif key == "\x15":
                    value = ""
                elif isinstance(key, str) and key.isprintable() and len(value) < 1000:
                    value += key
        finally:
            try:
                curses.curs_set(0)
            except curses.error:
                pass

    def edit(self):
        index = self.setting
        if index == 6:
            self.options["include_logs"] = not self.options["include_logs"]
            return
        targets = (self.options["targets"] + [""] * 3)[:3]
        initial = targets[index] if index < 3 else str(self.options[["extra_proxy", "interval", "duration"][index - 3]])
        value = self.prompt(self.settings()[index][0], initial)
        if value is None:
            return
        if index < 3:
            if value:
                parsed = urlsplit(value)
                if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                    raise ValueError("目标须为 HTTP/HTTPS 地址，且不含账户、查询参数和片段。")
            targets[index] = value
            if not any(targets):
                raise ValueError("至少保留一个检查目标。")
            self.options["targets"] = [v for v in targets if v]
        elif index == 3:
            if value:
                parsed = urlsplit(value)
                if parsed.scheme not in ("http", "socks5h") or parsed.hostname not in ("127.0.0.1", "localhost", "::1") or not parsed.port or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
                    raise ValueError("代理须为 http 或 socks5h 的本机回环地址和端口，不含账户密码。")
            self.options["extra_proxy"] = value
        else:
            number = int(value)
            low, high = (15, 300) if index == 4 else (60, 3600)
            if not low <= number <= high:
                raise ValueError(f"请输入 {low}–{high} 秒。")
            self.options["interval" if index == 4 else "duration"] = number
        self.notice = "设置已更新，仅在本次运行有效；下一次检查将采用新设置。"

    def exported(self, path: Any):
        """Keep a wrapped export path visible instead of truncating it in a toast."""
        offset = 0
        while True:
            self.screen.erase()
            h, w = self.screen.getmaxyx()
            rows = wrap("导出成功\n\n" + str(path) + "\n\n文件已保存在本机。可用 Finder 前往此路径，再通过 AirDrop 或 U 盘转移。分享前请检查报告内容。", max(1, w - 4))
            capacity = max(1, h - 3)
            offset = min(max(0, offset), max(0, len(rows) - capacity))
            for y, row in enumerate(rows[offset:offset + capacity], 1):
                self.put(y, 1 if w > 2 else 0, row)
            self.put(h - 1, 1 if w > 2 else 0, "Enter 返回 · ↑↓ 滚动")
            self.screen.refresh()
            try:
                key = self.screen.get_wch()
            except curses.error:
                continue
            if key in ("\n", "\r", "\x1b", curses.KEY_ENTER):
                return
            if key == "\x03":
                raise KeyboardInterrupt
            if key == curses.KEY_UP:
                offset -= 1
            elif key == curses.KEY_DOWN:
                offset += 1

    def choose_history(self):
        sessions = self.manager.sessions()
        if not sessions:
            self.notice = "没有已保存的历史记录；按 C 采集一次后即可保存。"
            return
        selected = 0
        while True:
            self.screen.erase()
            h, w = self.screen.getmaxyx()
            self.put(0, 1 if w > 2 else 0, "选择历史记录", curses.A_BOLD)
            self.put(1, 1 if w > 2 else 0, "↑↓ 选择 · Enter 查看 · Esc 取消")
            capacity = max(1, (h - 5) // 2)
            start = max(0, selected - capacity + 1)
            for position, item in enumerate(sessions[start:start + capacity]):
                index, row = start + position, 3 + position * 2
                context, headline = history_label(item)
                prefix = "> " if index == selected else "  "
                self.put(row, 1 if w > 2 else 0, prefix + context, curses.A_BOLD if index == selected else 0)
                self.put(row + 1, 1 if w > 2 else 0, "  " + headline)
            self.put(h - 1, 1 if w > 2 else 0, "查看旧记录不会停止后台采集。")
            self.screen.refresh()
            try:
                key = self.screen.get_wch()
            except curses.error:
                continue
            if key in ("\x1b", "q"):
                return
            if key == "\x03":
                raise KeyboardInterrupt
            if key in (curses.KEY_UP, "k"):
                selected = max(0, selected - 1)
            elif key in (curses.KEY_DOWN, "j"):
                selected = min(len(sessions) - 1, selected + 1)
            elif key in ("\n", "\r", curses.KEY_ENTER):
                session_id = sessions[selected]["id"]
                data = self.manager.history(session_id)
                self.history_id, self.history_data = session_id, data
                self.history_meta = sessions[selected]
                self.issue_index = 0
                self.page, self.offset = 1, 0
                self.notice = "正在查看历史记录。E 导出此记录；L 返回实时。"
                return

    def display_state(self, live_state: dict[str, Any]) -> dict[str, Any]:
        if not self.history_id:
            return live_state
        return dict(live_state, samples=self.history_data.get("samples", []),
                    events=self.history_data.get("events", []), session_id=self.history_id)

    def return_live(self):
        self.history_id, self.history_data = None, {}
        self.history_meta = {}
        self.issue_index = 0
        self.page, self.offset = 1, 0

    def action(self, key: Any, state: dict[str, Any]):
        if isinstance(key, str):
            key = key.lower()
        if key in ("q", "\x03"):
            self.running = False
        elif key in ("1", "2", "3", "4", "5", "6"):
            self.page, self.offset = int(key), 0
        elif key in ("[", "]") and self.page == 5:
            self.issue_index = max(0, self.issue_index + (-1 if key == "[" else 1))
            self.offset = 0
        elif key == "/":
            query = self.prompt("查找帮助（如 DNS、代理、超时；空白显示全部）", self.help_query)
            if query is not None:
                self.help_query = query
                self.page, self.offset = 3, 0
        elif key == "h":
            self.choose_history()
        elif key == "l":
            self.return_live()
            self.notice = "已返回实时记录。"
        elif key == "c":
            self.return_live()
            if state.get("busy") or state.get("monitoring"):
                self.notice = "检查或观察正在运行，请等待；按 M 可停止观察。"
            else:
                self.manager.collect(dict(self.options))
                self.notice = "开始采集。结果会自动保存在本机。"
        elif key == "m":
            self.return_live()
            if state.get("monitoring"):
                self.manager.stop()
                self.notice = "已请求停止观察；正在进行的检查可能仍需几秒结束。"
            elif state.get("busy"):
                self.notice = "当前检查结束后即可开始观察。"
            else:
                self.manager.start(dict(self.options))
                self.notice = "正在观察；按 N 可记录切换网络、代理或应用的时间。"
        elif key == "e":
            viewed = self.display_state(state)
            if not viewed.get("samples"):
                self.notice = "没有完成的检查可导出，请先按 C 检查。"
                return
            path = self.manager.export(session_id=self.history_id or state.get("session_id"), fmt="zip")
            self.notice = "已导出：" + str(path)
            self.exported(path)
        elif key == "n":
            if self.history_id:
                self.notice = "事件标记用于当前观察。请先按 L 返回实时。"
                return
            value = self.prompt("记录刚才的操作或现象（例如：切换到手机热点）")
            if value:
                self.manager.note(value)
                self.notice = "已记录事件标记。"
        elif key in ("\n", "\r", curses.KEY_ENTER) and self.page == 4:
            self.edit()
        elif key in (curses.KEY_UP, "k"):
            if self.page == 4:
                self.setting = max(0, self.setting - 1)
                self.offset = max(0, self.offset - 1)
            else:
                self.offset = max(0, self.offset - 1)
        elif key in (curses.KEY_DOWN, "j"):
            if self.page == 4:
                self.setting = min(6, self.setting + 1)
                if self.screen.getmaxyx()[0] < 22:
                    self.offset += 1
            else:
                self.offset += 1
        elif key == curses.KEY_NPAGE:
            self.offset += max(1, self.screen.getmaxyx()[0] - 10)
        elif key == curses.KEY_PPAGE:
            self.offset = max(0, self.offset - max(1, self.screen.getmaxyx()[0] - 10))
        elif key == curses.KEY_HOME:
            self.offset = 0
        elif key == curses.KEY_END:
            self.offset = 10**9

    def loop(self):
        self.screen.keypad(True)
        self.screen.timeout(200)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        if curses.has_colors():
            curses.start_color()
            try:
                curses.use_default_colors()
                background = -1
            except curses.error:
                background = curses.COLOR_BLACK
            for pair, foreground in ((1, curses.COLOR_GREEN), (2, curses.COLOR_YELLOW), (3, curses.COLOR_RED), (4, curses.COLOR_WHITE)):
                curses.init_pair(pair, foreground, background)
        while self.running:
            try:
                state = self.manager.state()
            except Exception as exc:
                state = {"error": f"无法读取状态：{exc}"}
            self.draw(self.display_state(state))
            try:
                key = self.screen.get_wch()
            except curses.error:
                continue
            try:
                self.action(key, state)
            except (ValueError, RuntimeError, OSError) as exc:
                self.notice = "操作失败：" + str(exc)
            except Exception as exc:
                self.notice = f"操作未完成（{type(exc).__name__}）：{exc}"


def run(manager: Any):
    """Run the TUI and always restore the terminal and stop its manager."""
    locale.setlocale(locale.LC_ALL, "")
    try:
        curses.wrapper(lambda screen: TerminalUI(screen, manager).loop())
    except KeyboardInterrupt:
        pass
    finally:
        manager.close()
