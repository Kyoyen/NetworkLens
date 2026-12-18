"""Offline, dependency-free terminal interface for Network Lens.

The manager owns collection, persistence and exports.  No network commands or
configuration changes are performed by this view.
"""
from __future__ import annotations

import curses
import json
import locale
import math
import re
import subprocess
import unicodedata
from typing import Any
from urllib.parse import urlsplit

from .collector import DEFAULT_TARGETS, MAX_TARGETS
from .diagnosis import reproduction_rows, trusted_system_probe


DEFAULT_OPTIONS = {
    "targets": DEFAULT_TARGETS,
    "extra_proxy": "", "interval": 30, "duration": 600, "include_logs": False,
}
LEVEL_NAMES = {"ok": "完成", "warn": "需留意", "error": "异常", "unknown": "未确定"}
PROXY_MODES = {"rule": "规则模式", "global": "全局模式", "direct": "直连模式", "script": "脚本模式"}


def listener_label(client):
    ports = client.get("listener_ports") or []
    return "监听端口 " + "、".join(map(str, ports)) if ports else ""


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


def copy_to_clipboard(content: str):
    subprocess.run(["/usr/bin/pbcopy"], input=content, text=True, check=True, timeout=3)


def readable(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return "；".join(readable(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, indent=2)
    return str(value or "未提供")


def privacy_sections(preview: dict[str, Any]) -> list[tuple[str, str]]:
    privacy = preview.get("privacy") or {}
    scope = preview.get("scope")
    if isinstance(scope, dict):
        scope = f"{scope.get('started') or '起始时间未记录'} 至 {scope.get('ended') or '结束时间未记录'}，共 {scope.get('sample_count', 0)} 次检查。"
    sections = [
        ("本次分享范围", readable(scope)),
        ("包含的信息", readable(privacy.get("included"))),
        ("已隐藏或排除", readable(privacy.get("removed"))),
    ]
    if privacy.get("warnings"):
        sections.append(("分享前需要核对", readable(privacy["warnings"])))
    return sections


SHARE_FLAGS = {
    "d": ("include_domains", "保留域名"),
    "t": ("include_proxy_details", "保留节点与规则详情"),
    "o": ("include_notes", "包含备注"),
    "x": ("include_raw", "包含原始输出"),
    "k": ("include_connections", "包含代理连接明细"),
}
SHARE_PROFILES = {"private": "隐私导出（默认）", "personal": "完整导出 · 发给自己的 AI", "custom": "自定义"}
COPY_FIELDS = {"f": ("ai_chat_text", "交给 AI 对话的全文"), "s": ("search_text", "短搜索词"),
               "p": ("question_text", "问题描述"), "a": ("agent_prompt", "Agent 交接词")}


HELP = [
    ("故障复现", "检查后按 9。S 已恢复，O 偶尔发生，F 填写 App 和操作。等待操作前采样，再回 App 重试。60 秒内按 S 成功、F 失败或 X 取消。再次按 F 可记录调整并对照。"),
    ("先做一次检查", "按 C 开始，通常需要几秒到二十秒。工具会读取这台 Mac 的网络设置，并访问检查设置中的网址。检查结果显示网页能否下载、失败在哪一步；登录、聊天、上传等功能请回到原来的应用中重试。检查不会修改网络设置，等待期间可以查看上次结果。"),
    ("观察一个时段", "按 M 开始，每 30 秒检查一次，默认持续 10 分钟。按 4 可调整频率和时长；观察期间按 M 停止。当前正在进行的检查可能要等到超时后才结束。"),
    ("记下你做过的操作", "按 N，输入例如‘11:20 切换到手机热点’。把真实操作与自动记录的变化放在同一时间线上，能帮助判断异常从哪里开始。"),
    ("搜索与求助", "按 7 生成分享预览，V 切换隐私档，I 描述故障，改动后按 R 重新生成。按 F 核对并复制 AI 对话全文，或按 W 核对并保存 .md，Y 确认，Esc 取消。复制后在 Cherry Studio / ChatGPT 对话里粘贴发送，或把 .md 拖进对话框。按 S 复制短搜索词。"),
    ("带到另一台设备求助", "按 E 先查看分享预览、内容范围和隐私说明；确认后按 Y 保存 ZIP，Esc 取消。解压后先用浏览器打开 report.html 检查内容，再传输 ZIP。交给其他 Agent 时请它先读「交给Agent.md」。默认包不含原始命令输出和人工备注；本机第 2 页的原文不要直接外发。"),
    ("检查范围与缺失信息", "可采集本机接口、路由、DNS、系统代理、可见 VPN 状态和所选网址的请求结果，并记录变化。按 8 查看受支持代理软件返回的模式、策略组当前选择和连接命中摘要。完整规则、节点服务器配置、App 内部请求、账号登录状态和数据包内容未采集；控制接口读取失败时会说明原因和手动查看方法。"),
    ("代理选择与实际命中", "在概览按 G 手动补充代理信息。按 8 查看代理快照：G 显示捕获时的模式和策略组选择，V 显示实际连接记录；[ 和 ] 切换记录。某组当前选择了一个节点，并不能证明所有网站使用它；单条连接的规则和代理链才是该连接的命中依据。连接可能来自其他应用，已结束的短连接也可能不在快照中。页面含本机访问记录，请勿直接外发。"),
    ("查看以前的记录", "按 H 打开历史记录，上下键选择、Enter 查看。历史模式显示这段记录的最后一次检查及已记录的变化；按 E 导出整段记录的全部检查。按 L 返回实时；按 C 也会返回实时并发起新检查。历史查看不会停止后台观察。"),
    ("网络接口", "Wi-Fi、以太网和 VPN 都会建立接口。en0 等通常是物理接口，utun 是虚拟隧道。接口存在或处于 active 状态，不等于已经能访问互联网。"),
    ("路由与 TUN", "路由告诉系统从哪里发出数据。默认路由经过 utun 时，关闭系统代理开关后，流量仍可能进入 VPN 或代理隧道。‘未指定代理’测试也不能绕过操作系统的隧道。"),
    ("系统代理、环境变量与 PAC", "系统代理是 macOS 提供给应用的配置，部分应用会忽略它。HTTP_PROXY 等变量只代表当前启动进程继承的环境。PAC 是自动选代理的脚本；本工具未运行 PAC 规则。要查看某个网站实际使用哪个代理，请打开代理软件的连接日志。"),
    ("DNS", "DNS 解析是把网址中的域名转换为 IP 地址。解析失败可能来自 DNS 服务、隧道规则或目标域名本身。配置里存在 DNS 地址，只证明设置存在，不能证明它可用。"),
    ("HTTP 401 / 403 / 429", "收到这些状态码说明至少拿到了 HTTP 响应。401 常与身份验证有关，403 可能是访问规则、地区限制或安全挑战，429 常与限流有关。仅凭状态码无法确认具体原因或业务是否可用。"),
    ("超时、拒绝连接与 TLS", "超时可能发生在解析、连接、代理握手或服务器处理阶段；查看证据中的 curl 输出进一步区分。拒绝连接常表示端口未监听或主动拒绝。TLS 错误可能涉及证书、时间或中间网络设备；不要通过关闭证书校验来证明网络正常。"),
    ("权限不足、命令缺失或输出截断", "某些 macOS 日志需要额外权限，工具会记录读取失败。没有读到日志不能推断系统没有异常。超时与截断意味着证据不完整；本工具不会自动申请管理员权限。"),
    ("如何搜索", "先按 7，再按 S 复制短搜索词，粘贴到搜索引擎；结果太宽时添加故障应用名或错误代码。优先查看系统或软件官方说明，核对是否适用于自己的版本。搜索词用于找相似故障，不能确认根因。按 P 复制问题描述，再补充发生时间、实际操作和应用报错，发给愿意协助的人。"),
    ("数据与退出", "采集结果会保存在本机数据目录。无需 Agent 或互联网即可打开界面、查看已有记录并导出。Q 退出会结束本界面开启的观察；关闭前可先导出。界面切换不会停止正在进行的采集。"),
]


class TerminalUI:
    def __init__(self, screen: Any, manager: Any):
        self.screen, self.manager = screen, manager
        self.page, self.offset, self.setting = 1, 0, 0
        self.options = dict(DEFAULT_OPTIONS, targets=list(DEFAULT_OPTIONS["targets"]))
        try:
            state = manager.state()
        except (ValueError, OSError):
            state = {}
        if isinstance(state, dict):
            self.options.update({key: state["prefs"][key] for key in DEFAULT_OPTIONS
                                 if state.get("prefs", {}).get(key) is not None})
        self.notice = "按 C 做一次检查；按 3 查看说明。"
        self.running = True
        self.history_id: str | None = None
        self.history_data: dict[str, Any] = {}
        self.history_meta: dict[str, Any] = {}
        self.issue_index = 0
        self.remedy_index = 0
        self.help_query = ""
        self.share_preview: dict[str, Any] = {}
        self.proxy_view = "groups"
        self.connection_index = 0
        self.share_options: dict[str, Any] = {}
        self.share_dirty = False
        self.share_profile = "private"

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
        case = state.get("reproduction") or {}
        status = case.get("status")
        recovered = bool(case and case["attempts"][-1]["outcome"] == "success")
        if recovered:
            issues = [issue for issue in issues if issue.get("id") not in ("app_check", "app_proxy_hint")]
        if self.page in (1, 9) and (sample or self.page == 9):
            if self.history_id:
                if self.page == 9:
                    add("历史复现 · 只读 · L 返回实时", bold=True)
                elif case or state.get("reproduction_history"):
                    add("9 查看历史复现 · 只读")
            elif status == "running":
                ready = any(s.get("phase") == "before" for s in case["attempts"][-1]["samples"])
                hint = "回到 App 重做原操作" if ready else "正在采集操作前状态，请稍候"
                add(f"复现剩余 {case['remaining_seconds']} 秒 · {hint}", "warn", True)
                add("S 操作成功 · F 操作失败 · X 取消复现")
            elif status == "finishing":
                add("反馈已记录，正在采集操作后状态，请稍候。", bold=True)
            elif state.get("busy") or state.get("monitoring") or not sample:
                if self.page == 9:
                    add("请等待检查结束或按 M 停止观察。" if sample else "请先按 C 完成一次检查。")
            elif case:
                if self.page == 1:
                    short("9 复现对照 · " + case["assessment"]["title"] + " · F 再次验证")
                else:
                    add("F 再次验证 · 可记录调整并比较结果")
                if case["attempts"][-1]["outcome"] == "occasional":
                    add("M 开始持续观察 · N 标记故障发生时间")
            else:
                add("原操作如何？ S 已恢复 · F 仍失败，开始复现 · O 偶尔发生", bold=True)
        if self.page == 9:
            if not case:
                add("本次检查暂无复现记录。")
            if case:
                self.replay_details(case, add)
            for archived in reversed(state.get("reproduction_history") or []):
                add("此前的复现 · 只读", bold=True)
                self.replay_details(archived, add)
        elif self.page == 1:
            clients = (sample.get("proxy_runtime") or {}).get("clients") or []
            known = [client for client in clients if client.get("running") is True or
                     (client.get("mode") and client.get("running") is not False)]
            manual = state.get("manual_proxy") or {}
            if manual:
                add("代理（手动补充）：" + " · ".join(manual[key] for key in ("software", "mode", "node", "rule") if manual.get(key)))
            if not known and not self.history_id:
                add("未取得代理运行状态，按 G 手动补充代理信息。")
            if not sample:
                add("还没有采集结果", bold=True)
                add("按 C 检查此刻的网络；按 M 连续观察十分钟。")
                add("先按 4 填写出问题的网址；按 H 查看以前的记录。")
                add("检查会访问所选站点，并在本机保存结果。")
                add("可读取接口、路由、DNS、系统代理与 VPN 状态；按 8 查看支持的代理模式、策略组选择与连接摘要。")
                add("完整规则、节点服务器配置和 App 内部请求未采集。")
                add("完成后按 7 复制搜索词和问题描述，或按 E 预览并导出求助包。")
            else:
                summary = sample.get("summary") or {}
                add(summary.get("title", "已完成采集"), summary.get("level", "unknown"), True)
                add(summary.get("detail", ""))
                if assessment.get("snapshot_note") and not recovered:
                    add(assessment["snapshot_note"] + " 按 6 查看观察结论。")
                if known:
                    shown = [c for c in known if c.get("listener_ports")] or known[:1]
                    for client in shown:
                        cores = "、".join(name for name in client.get("listener_processes") or [] if name != client.get("app"))
                        evidence = " · ".join(filter(None, (listener_label(client), cores, PROXY_MODES.get(client.get("mode"))))) or "已检测到进程"
                        add(f"本机代理软件：{client.get('app', '')} · {evidence}")
                    others = len(known) - len(shown)
                    if others:
                        add(f"另有 {others} 项运行中，按 8 查看详情。")
                add(f"最近检查 {clock(sample.get('timestamp'))} · 5 排查详情 · 2 配置与原始信息")
                add("8 代理模式与实际命中 · 7 搜索与求助 · E 预览导出")
                add()
                probes = sample.get("probes", [])
                system_targets = {p.get("target") for p in probes if p.get("route") == "explicit_proxy"
                                  and p.get("system_proxy_for_target") is True}
                for probe in probes:
                    try:
                        host = urlsplit(probe.get("target", "")).hostname or probe.get("target", "")
                    except ValueError:
                        host = probe.get("target", "")
                    if probe.get("route") == "explicit_proxy":
                        route = ("系统代理" if probe.get("system_proxy_for_target") is True else
                                 "手动对照代理" if probe.get("proxy_source") == "manual" else "本机代理")
                    else:
                        route = "未指定代理（对照）" if probe.get("target") in system_targets else "未指定代理"
                    latency = probe.get("latency_ms")
                    timing = f" · {latency:.0f} ms" if isinstance(latency, (int, float)) else ""
                    code = f"HTTP {probe['http_code']}" if probe.get("http_code") else "无 HTTP 响应"
                    curl = probe.get("returncode")
                    error_code = f" · curl {curl}" if isinstance(curl, int) and curl else ""
                    add(f"{host} · {route} · {LEVEL_NAMES.get(probe.get('status'), '未确定')} · {code}{error_code}{timing}", probe.get("status", ""))
                if issues:
                    add()
                    add("现在可以做", bold=True)
                    if issues[0].get("title") != summary.get("title"):
                        add(issues[0].get("title", ""), issues[0].get("level", "unknown"))
                    steps(issues[0])
                    if len(issues) > 1:
                        add(f"另有 {len(issues) - 1} 项说明，按 5 逐项查看。")
                elif recovered:
                    add(case["assessment"]["next_step"])
                else:
                    add("按 C 再次检查；问题偶发时按 M 持续观察。")
                remedies = sample.get("remedies") or []
                if remedies:
                    self.remedy_index = min(self.remedy_index, len(remedies) - 1)
                    remedy = remedies[self.remedy_index]
                    add()
                    add(f"可以自己尝试的修复 {self.remedy_index + 1}/{len(remedies)}", bold=True)
                    add("[ 上一项 · ] 下一项" + (" · Y 复制本项命令" if remedy.get("commands") else ""))
                    add(remedy["title"], bold=True)
                    add("依据：" + remedy["evidence"])
                    add(f"风险：{remedy['risk']}。{remedy.get('explanation', '')}")
                    for number, step in enumerate(remedy["gui_steps"], 1):
                        add(f"{number}. {step}")
                    for command in remedy["commands"]:
                        add("命令（需要管理员密码）" if command["needs_admin"] else "命令")
                        add(command["cmd"], raw=True)
                        add(command["note"])
                    add("恢复方法：" + remedy["undo"])
                    add("验证方法：" + remedy["verify"])
            events = state.get("events") or []
            if events:
                add()
                add("最近 5 条动态 · 按 6 查看完整时间线", bold=True)
                for event in events[-5:]:
                    short(f"{clock(event.get('timestamp'))} {event.get('title', '')} · {event.get('detail', '')}")
        elif self.page == 2:
            add("配置与原始信息", bold=True)
            add("这里是本机原文，可能含域名、地址、设备标识和日志。请勿直接外发；按 7 或 E 使用安全分享内容。", "warn")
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
            add(f"上下键选择，Enter 修改。最多 {MAX_TARGETS} 个网址，设置将在下次检查时使用。")
            add()
            for index, (label, value) in enumerate(self.settings()):
                add(("> " if index == self.setting else "  ") + label + "：" + str(value), "ok" if index == self.setting else "", index == self.setting)
            add()
            add("常用间隔：15 / 30 / 60 秒；时长：300（5 分钟）/ 600（10 分钟）/ 1800（30 分钟）。")
            add("本机代理留空时自动跟随系统。手动对照请填写代理软件显示的本机 HTTP 或 SOCKS5 地址和端口。")
            add("系统日志默认关闭。打开后尝试读取最近 5 分钟的网络日志；可能因权限而缺失。导出后请检查再分享。")
            add("目标会收到检查请求；网址不能包含账户、查询参数或片段。耗时检查不会并发堆积。")
        elif self.page == 5:
            if recovered and not issues:
                add(case["assessment"]["title"], bold=True)
                add(case["assessment"]["next_step"])
            elif not issues:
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
            session = state.get("session_assessment") or {}
            count = session.get("sample_count", len(samples))
            add("本次观察结论", bold=True)
            if count < 3:
                add(f"已观察 {count} 轮，至少 3 轮后给出结论。")
            else:
                add(session.get("title", "会话结论未取得"), session.get("level", "unknown"), True)
                if session.get("explanation"):
                    add(session["explanation"])
                if session.get("scope_explanation"):
                    add("影响面：" + session["scope_explanation"])
                if session.get("targets"):
                    add("网址 × 路径 · 网络可达率 · 最长连续失败 · p50/p95（毫秒）", bold=True)
                for key, stats in (session.get("targets") or {}).items():
                    target, _, method = key.rpartition("|")
                    method = {"explicit_proxy": "本机代理", "no_explicit_proxy": "未指定代理"}.get(method, "路径未记录")
                    latency = stats.get("latency") or {}
                    times = "/".join(f"{latency[k]:g}" if latency.get(k) is not None else "—" for k in ("p50", "p95"))
                    suffix = f" · {method} · {stats['success_rate']:.1%} · {stats['longest_fail_streak']} 轮 · {times}"
                    room = max(1, columns - width(suffix))
                    label = target if width(target) <= room else crop(target, room - 1) + "…"
                    add(label + suffix)
                for trigger in session.get("triggers") or []:
                    short(f"疑似触发 {clock(trigger.get('timestamp'))} · " +
                          ("；".join(trigger.get("changes") or []) or "未记录到对应配置变化"))
            add()
            add("完整时间线 · 1 返回概览", bold=True)
            events = state.get("events") or []
            if not events:
                add("暂无动态。按 C 检查，或按 N 记录当前现象。")
            for event in events:
                add()
                add(f"{event.get('timestamp', '')}  {event.get('title', '')}", bold=True)
                add(event.get("detail", ""))
        elif self.page == 7:
            add("搜索与求助", bold=True)
            add("F 复制交给 AI 对话的全文 · W 保存 .md · R 重新生成预览", bold=True)
            add("复制后在 Cherry Studio / ChatGPT 对话里粘贴发送；或把保存的 .md 拖进对话框。")
            add("V 切换隐私档：" + SHARE_PROFILES[self.share_profile], bold=True)
            if self.share_options.get("include_domains") and self.share_options.get("include_proxy_details"):
                add("域名和节点名会出现在文件里，只建议发给你自己配置的 AI 模型", "warn")
            for key, (option, label) in SHARE_FLAGS.items():
                add(f"{key.upper()} {label}：{'开' if self.share_options.get(option) else '关'}")
            add("I 补充故障现象：" + (self.share_options.get("context") or "未填写"))
            add("S 复制搜索词 · P 复制问题描述 · A 复制交接词 · E 保存完整 ZIP")
            add("ZIP 供能解压的 Agent 或技术人员使用，可打开 report.html 查看完整报告。")
            if not self.share_preview:
                add("分享选项已改变，请按 R 重新生成预览。" if self.share_dirty else "请先按 C 完成一次检查，再按 7 生成求助内容。")
            else:
                add("本页显示生成预览时的快照。分享前请核对实际内容。")
                for title, body in privacy_sections(self.share_preview):
                    add(title, bold=True)
                    add(body, raw=True)
                for field, label in COPY_FIELDS.values():
                    if self.share_preview.get(field):
                        add()
                        add(label, bold=True)
                        add(self.share_preview[field], raw=True)
        elif self.page == 8:
            runtime = sample.get("proxy_runtime") or {}
            clients = sorted(runtime.get("clients") or [], key=lambda c: not c.get("listener_ports"))
            add("代理状态 · G 当前选择 · V 实际连接", bold=True)
            add("本机访问记录可能包含私密域名、规则和节点名称。请勿直接外发，分享请按 7 或 E。", "warn")
            add("捕获时间：" + str(runtime.get("captured_at") or sample.get("timestamp") or "尚未采集"))
            add("当前选择是配置快照；实际命中来自对应连接返回的规则和代理链。")
            if not clients:
                add("未取得代理运行记录。请按 C 检查；旧记录可能没有这项数据。")
            statuses = {"ok": "已读取", "partial": "部分读取", "unknown": "接口未取得", "unsupported": "控制接口未适配",
                        "detected": "已检测到进程", "not_running": "未运行"}
            for client in clients:
                add()
                mode = client.get("mode")
                add(" · ".join(filter(None, (client.get("app", "代理软件"), listener_label(client),
                                              statuses.get(client.get("status"), "未取得"), PROXY_MODES.get(mode, mode)))), bold=True)
                only_process = client.get("status") in ("unsupported", "detected")
                if client.get("source") and self.proxy_view == "groups":
                    add("来源：" + str(client["source"]))
                if client.get("listener_ports") or (client.get("status") != "ok" and (self.proxy_view == "groups" or only_process)):
                    add(client.get("reason", ""))
                if client.get("status") != "ok" and (self.proxy_view == "groups" or only_process):
                    for error in client.get("errors") or []:
                        add(f"{error.get('part', '')}：{error.get('reason', '')}")
                    for instruction in client.get("manual_steps") or []:
                        add("手动查看：" + str(instruction))
                if only_process or client.get("status") == "not_running":
                    continue
                if self.proxy_view == "groups":
                    groups = client.get("groups") or []
                    add(f"策略组当前选择 · {len(groups)} 组 · 按 V 查看实际连接")
                    for group in groups:
                        add(f"{group.get('name') or '未命名组'} [{group.get('type') or '类型未记录'}] → {group.get('selected') or '选择未取得'}", raw=True)
                    if not groups:
                        add("没有可显示的策略组选择。")
                if client.get("connections_truncated"):
                    add(f"接口返回 {client.get('connection_count', '多条')} 个连接，本次只保存前 {len(client.get('connections') or [])} 条。", "warn")
            if self.proxy_view == "connections":
                records = [(client, conn) for client in clients for conn in client.get("connections") or []]
                add()
                if not records and clients and all(c.get("status") in ("unsupported", "detected", "not_running") for c in clients):
                    add("本轮没有可读取的连接接口。请在运行的软件内核对连接日志。")
                elif not records:
                    add("本次快照没有实际连接记录；已结束的短连接可能未返回，不能由此确认没有访问或规则命中。")
                else:
                    self.connection_index = min(max(0, self.connection_index), len(records) - 1)
                    client, conn = records[self.connection_index]
                    add(f"实际连接 {self.connection_index + 1}/{len(records)} · [ 上一条 · ] 下一条", bold=True)
                    for label, value in (
                        ("来源", client.get("app")), ("目标域名", conn.get("host")),
                        ("目标地址", conn.get("destination_ip")), ("目标端口", conn.get("destination_port")),
                        ("网络协议", conn.get("network")), ("命中规则类型", conn.get("rule")),
                        ("命中规则内容", conn.get("rule_payload")),
                        ("实际代理链（接口返回顺序）", " → ".join(str(x) for x in conn.get("chains") or [])),
                        ("连接开始时间", conn.get("start")),
                    ):
                        add(label + "：" + str(value or "未返回"), raw=True)
                    add("该记录仅证明这条连接的命中结果；这里没有采集能证明所属 App 的进程信息。")
            for limitation in runtime.get("limitations") or []:
                add()
                add("采集限制：" + str(limitation))
        return result

    @staticmethod
    def replay_details(case, add):
        outcomes = {"pending": "未反馈", "success": "成功", "failure": "失败", "occasional": "偶尔发生",
                    "cancelled": "已取消", "timeout": "超时未反馈"}
        context = " · ".join(case.get(k) or "" for k in ("app", "operation", "symptom", "target") if case.get(k))
        if context:
            add(context, raw=True)
        if "references" in case and case.get("app"):
            add("参照网址 · " + ("、".join(case["references"]) or "上次检查没有其他可用网址"), raw=True)
        if case["status"] not in ("running", "finishing"):
            assessment = case["assessment"]
            add(assessment["title"], bold=True)
            add(assessment["explanation"])
            add("下一步 · " + assessment["next_step"], bold=True)
        for index, attempt in reversed(list(enumerate(case["attempts"], 1))):
            add(f"第 {index} 次 · {clock(attempt['started'])} · 本人反馈 {outcomes.get(attempt['outcome'], '未记录')}", bold=True)
            for key, label in (("change", "调整"), ("error", "报错")):
                if attempt.get(key):
                    add(label + " · " + attempt[key], raw=True)
            if not attempt.get("samples"):
                continue
            rows = list(reproduction_rows(attempt, case.get("target")))
            for phase, label in (("before", "操作前"), ("during", "操作中"), ("after", "操作后")):
                points = [row for row in rows if row[0].get("phase") == phase]
                if not points:
                    add(label + " · 暂无网站结果")
                for point, probe, role, _, _ in points:
                    route = "未指定代理"
                    if probe.get("route") == "explicit_proxy":
                        route = "系统代理" if trusted_system_probe(point, probe) else "指定代理"
                    http = f"HTTP {probe['http_code']}" if probe.get("http_code") else "无 HTTP 响应"
                    rc = f" · curl {probe['returncode']}" if probe.get("returncode") else ""
                    add(f"{label} {clock(point.get('timestamp'))} · {role} {probe['target']} · {route} · {http}{rc}", raw=True)

    def settings(self) -> list[tuple[str, str]]:
        targets = self.options["targets"] + [""] * MAX_TARGETS
        return [(f"目标 {i + 1}", targets[i] or "（不检查）") for i in range(MAX_TARGETS)] + [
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
        nav = "1概览 2原始 3帮助 4设置 5排查 6动态 7求助 8代理 9复现"
        self.put(3, 2, nav if w >= 58 else "1概览 2原始 3帮助 4设置 5排查 6动态", curses.A_BOLD)
        if w < 58:
            self.put(2, 2, "H 历史 · L 实时 · 7 求助 · 8 代理 · 9 复现")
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

    def prompt(self, title: str, initial: str = "", *, feedback: bool = False) -> str | None:
        value = clean(initial).replace("\n", " ")
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        try:
            while True:
                h, w = self.screen.getmaxyx()
                y = max(0, h - 4)
                heading = title
                if feedback:
                    live = self.manager.state()
                    current = live.get("reproduction") or {}
                    if current.get("status") != "running" or not current["remaining_seconds"]:
                        self.notice = "本轮已结束，未提交报错。"
                        return None
                    self.draw(live)
                    heading = f"剩余 {current['remaining_seconds']} 秒 · {title}"
                for row in range(y, h):
                    self.screen.move(row, 0)
                    self.screen.clrtoeol()
                self.put(y, 1 if w > 2 else 0, heading, curses.A_BOLD)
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
        if index == MAX_TARGETS + 3:
            self.options["include_logs"] = not self.options["include_logs"]
            return
        targets = (self.options["targets"] + [""] * MAX_TARGETS)[:MAX_TARGETS]
        initial = targets[index] if index < MAX_TARGETS else str(self.options[["extra_proxy", "interval", "duration"][index - MAX_TARGETS]])
        value = self.prompt(self.settings()[index][0], initial)
        if value is None:
            return
        if index < MAX_TARGETS:
            if value:
                parsed = urlsplit(value)
                if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                    raise ValueError("目标须为 HTTP/HTTPS 地址，且不含账户、查询参数和片段。")
            targets[index] = value
            if not any(targets):
                raise ValueError("至少保留一个检查目标。")
            self.options["targets"] = [v for v in targets if v]
        elif index == MAX_TARGETS:
            if value:
                parsed = urlsplit(value)
                if parsed.scheme not in ("http", "socks5h") or parsed.hostname not in ("127.0.0.1", "localhost", "::1") or not parsed.port or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
                    raise ValueError("代理须为 http 或 socks5h 的本机回环地址和端口，不含账户密码。")
            self.options["extra_proxy"] = value
        else:
            number = int(value)
            low, high = (15, 300) if index == MAX_TARGETS + 1 else (60, 3600)
            if not low <= number <= high:
                raise ValueError(f"请输入 {low}–{high} 秒。")
            self.options["interval" if index == MAX_TARGETS + 1 else "duration"] = number
        self.notice = "设置已更新，仅在本次运行有效；下一次检查将采用新设置。"

    def exported(self, path: Any):
        """Keep a wrapped export path visible instead of truncating it in a toast."""
        offset = 0
        while True:
            self.screen.erase()
            h, w = self.screen.getmaxyx()
            if str(path).endswith(".md"):
                message = f"AI 对话文件已保存到本机\n\n{path}\n\n把这个 .md 文件拖进 Cherry Studio / ChatGPT 的对话框，再发送“请按文件里的要求帮我排查”。"
            else:
                message = f"完整求助包已保存到本机\n\n{path}\n\n可将 ZIP 交给能解压的 Agent 或技术人员，解压后打开 report.html 核对内容。"
            rows = wrap(message, max(1, w - 4))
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

    def prepare_share(self, state: dict[str, Any]) -> dict[str, Any] | None:
        self.share_preview = {}
        if not self.history_id and (state.get("reproduction") or {}).get("status") in ("running", "finishing"):
            self.notice = "复现结束后再按 R 生成预览。"
            return None
        if not self.display_state(state).get("samples"):
            self.notice = "没有完成的检查可分享，请先按 C 检查。"
            return None
        self.share_preview = self.manager.prepare_share(
            session_id=self.history_id or state.get("session_id"), options=dict(self.share_options))
        self.share_dirty = False
        return self.share_preview

    def review_share(self, preview: dict[str, Any], content_key: str | None = None, *, save_ai: bool = False) -> bool:
        offset = 0
        if content_key:
            label = next(label for field, label in COPY_FIELDS.values() if field == content_key)
            operation = "保存 AI 对话 .md" if save_ai else "复制" + label
            sections = [(label, readable(preview.get(content_key)))] + privacy_sections(preview)
        else:
            operation = "保存 ZIP 求助包"
            sections = privacy_sections(preview)
            if preview.get("preview_text"):
                sections.append(("实际分享内容预览", readable(preview["preview_text"])))
        while True:
            self.screen.erase()
            h, w = self.screen.getmaxyx()
            lines = wrap("分享前核对 · " + operation + "\n以下是本次操作的内容与范围。Y 明确确认；Esc 取消。", max(1, w - 4))
            for title, body in sections:
                lines += [""] + wrap(title + "\n" + body, max(1, w - 4))
            capacity = max(1, h - 3)
            offset = min(max(0, offset), max(0, len(lines) - capacity))
            for y, line in enumerate(lines[offset:offset + capacity], 1):
                self.put(y, 1 if w > 2 else 0, line)
            self.put(h - 1, 1 if w > 2 else 0, "Y 确认 · Esc 取消 · ↑↓/PgDn 滚动")
            self.screen.refresh()
            try:
                key = self.screen.get_wch()
            except curses.error:
                continue
            if key in ("y", "Y"):
                return True
            if key in ("\x1b", "q", "Q"):
                return False
            if key == "\x03":
                raise KeyboardInterrupt
            if key in (curses.KEY_DOWN, "j"):
                offset += 1
            elif key in (curses.KEY_UP, "k"):
                offset -= 1
            elif key == curses.KEY_NPAGE:
                offset += capacity
            elif key == curses.KEY_PPAGE:
                offset -= capacity
            elif key == curses.KEY_HOME:
                offset = 0
            elif key == curses.KEY_END:
                offset = len(lines)

    def copy_share(self, key: str, state: dict[str, Any]):
        if self.share_dirty:
            self.notice = "分享选项已改变，请按 R 重新生成预览后再复制。"
            return
        field, _ = COPY_FIELDS[key]
        preview = self.share_preview or self.prepare_share(state)
        if not preview:
            return
        if key == "f" and not preview.get("review_id"):
            raise ValueError("未取得有效分享预览，请按 R 重新生成。")
        if key != "s" and not self.review_share(preview, field):
            self.notice = "已取消复制；剪贴板未改变。"
            return
        content = str(preview.get(field) or "")
        if not content.strip():
            raise ValueError("没有可复制的内容，请按 R 重新生成。")
        try:
            copy_to_clipboard(content)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError("复制失败，可在第 7 页查看全文，或按 E 保存含文本的求助包。" + str(exc)) from exc
        self.notice = {"f": "已复制 AI 对话全文，可粘贴到 Cherry Studio / ChatGPT 对话框。",
                       "s": "已复制短搜索词。请到有网设备的搜索引擎粘贴，必要时加入故障 App 名。",
                       "p": "已复制问题描述。补充实际操作和 App 报错，核对后发送给协助排查的人。",
                       "a": "已复制 Agent 交接词。将它与已核对的 ZIP 一起交给另一台设备上的 Agent。"}[key]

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
                self.remedy_index = 0
                self.share_preview = {}
                self.page, self.offset = 1, 0
                self.notice = "正在查看历史记录。E 导出此记录；L 返回实时。"
                return

    def display_state(self, live_state: dict[str, Any]) -> dict[str, Any]:
        if not self.history_id:
            return live_state
        return dict(live_state, samples=self.history_data.get("samples", []),
                    events=self.history_data.get("events", []), session_id=self.history_id,
                    session_assessment=self.history_data.get("session_assessment", {}),
                    reproduction=self.history_data.get("reproduction"),
                    reproduction_history=self.history_data.get("reproduction_history", []),
                    manual_proxy=self.history_data.get("manual_proxy", {}))

    def edit_manual_proxy(self, state: dict[str, Any]):
        if self.history_id:
            self.notice = "按 L 返回实时记录后，再补充当前会话的代理信息。"
            return
        current = state.get("manual_proxy") or {}
        result = {}
        for key, title in (
            ("software", "代理软件名"),
            ("mode", "代理模式（rule / global / direct / pac / unknown，或留空）"),
            ("node", "节点名（勿填订阅链接或密钥）"),
            ("rule", "命中规则（勿填订阅链接或密钥）"),
        ):
            value = self.prompt(title, current.get(key, ""))
            if value is None:
                return
            result[key] = value
        try:
            self.manager.set_manual_proxy(result)
        except ValueError as exc:
            self.notice = str(exc)
            return
        self.share_preview = {}
        self.notice = "手动代理信息已保存。" if any(value.strip() for value in result.values()) else "已清除手动代理信息。"

    def return_live(self):
        self.history_id, self.history_data = None, {}
        self.history_meta = {}
        self.issue_index = 0
        self.remedy_index = 0
        self.share_preview = {}
        self.page, self.offset = 1, 0

    def replay_action(self, key, state):
        if self.history_id:
            self.notice = "历史复现只读。按 L 返回实时。"
            return
        case = state.get("reproduction") or {}
        if case.get("status") == "running":
            error = ""
            if key == "f":
                error = self.prompt("错误码或简短报错（可留空，勿填凭据）", feedback=True)
                if error is None:
                    return
            elif key == "o":
                return
            outcome = {"s": "success", "f": "failure", "x": "cancelled"}[key]
            self.manager.finish_reproduction(dict(outcome=outcome, error=error))
        elif state.get("busy") or state.get("monitoring") or case.get("status") == "finishing":
            self.notice = "请等待本轮结束或按 M 停止持续观察。"
            return
        elif not state.get("samples"):
            self.notice = "请先按 C 完成一次检查。"
            return
        elif key == "f":
            data = {}
            for field, title in (("app", "App 名称（必填，勿填凭据）"), ("operation", "要重复的操作（必填）"),
                                 ("symptom", "故障现象（可留空）"), ("target", "服务网址（可留空，HTTP/HTTPS，去掉参数）· 从上次检查选参照"),
                                 ("change", "做了什么调整（可留空，回车开始 60 秒复现）")):
                value = self.prompt(title, case.get(field, ""))
                if value is None:
                    return
                data[field] = value
            self.manager.start_reproduction(data)
        elif not case and key in ("s", "o"):
            self.manager.finish_reproduction(dict(outcome="success" if key == "s" else "occasional"))
        else:
            return
        self.page, self.offset = 9, 0
        self.share_preview = {}
        self.notice = "网站探测无法确认 App 内的操作结果。"

    def action(self, key: Any, state: dict[str, Any]):
        if isinstance(key, str):
            key = key.lower()
        if key in ("q", "\x03"):
            self.running = False
        elif key in ("1", "2", "3", "4", "5", "6", "8", "9"):
            self.page, self.offset = int(key), 0
        elif self.page in (1, 9) and key in ("s", "f", "o", "x"):
            self.replay_action(key, state)
        elif key == "7" or (key == "r" and self.page == 7):
            self.page, self.offset = 7, 0
            self.prepare_share(state)
        elif key in COPY_FIELDS and self.page == 7:
            self.copy_share(key, state)
        elif self.page == 7 and (key in SHARE_FLAGS or key in ("i", "v")):
            if key == "v":
                personal = self.share_profile != "personal"
                self.share_profile = "personal" if personal else "private"
                for option, _ in SHARE_FLAGS.values():
                    self.share_options[option] = personal and option in ("include_domains", "include_proxy_details")
            elif key == "i":
                context = self.prompt("补充故障 App、操作与错误（最多 500 字；勿填链接密钥）", self.share_options.get("context", ""))
                if context is None:
                    return
                if len(context) > 500:
                    raise ValueError("补充现象不能超过 500 字。")
                self.share_options["context"] = context
            else:
                self.share_profile = "custom"
                option, _ = SHARE_FLAGS[key]
                self.share_options[option] = not self.share_options.get(option, False)
            self.share_preview = {}
            self.share_dirty = True
            self.offset = 0
            self.notice = "分享选项已改变，旧预览已清除；按 R 重新生成，再核对并确认。"
        elif self.page == 1 and key in ("[", "]", "y"):
            displayed = self.display_state(state)
            samples = displayed.get("samples") or []
            remedies = samples[-1].get("remedies", []) if samples else []
            if not remedies:
                return
            if key in ("[", "]"):
                self.remedy_index = min(max(0, self.remedy_index + (1 if key == "]" else -1)), len(remedies) - 1)
                rows = self.rows(displayed, max(1, self.screen.getmaxyx()[1] - 5))
                self.offset = next((i for i, (line, _) in enumerate(rows) if line.startswith("可以自己尝试的修复")), 0)
                return
            remedy = remedies[min(self.remedy_index, len(remedies) - 1)]
            commands = "\n".join(command["cmd"] for command in remedy["commands"])
            if not commands:
                self.notice = "本项可在界面操作，没有终端命令。"
                return
            try:
                copy_to_clipboard(commands)
            except (OSError, subprocess.SubprocessError) as exc:
                raise RuntimeError("复制失败，可在概览页查看本项的完整命令。") from exc
            self.notice = "已复制本项命令，请按说明选择需要的步骤。"
        elif key in ("[", "]") and self.page == 5:
            self.issue_index = max(0, self.issue_index + (-1 if key == "[" else 1))
            self.offset = 0
        elif key in ("g", "v") and self.page == 8:
            self.proxy_view = "groups" if key == "g" else "connections"
            self.offset = 0
        elif key == "g" and self.page == 1:
            self.edit_manual_proxy(state)
        elif key in ("[", "]") and self.page == 8:
            self.proxy_view = "connections"
            self.connection_index = max(0, self.connection_index + (-1 if key == "[" else 1))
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
                self.page = 6
                self.notice = "正在观察；按 N 可记录切换网络、代理或应用的时间。"
        elif key == "e" or (key == "w" and self.page == 7):
            save_ai = key == "w"
            if self.share_dirty:
                self.notice = "分享选项已改变，请按 7 回求助页重新生成预览。"
                return
            viewed = self.display_state(state)
            if not viewed.get("samples"):
                self.notice = "没有完成的检查可导出，请先按 C 检查。"
                return
            preview = self.share_preview if save_ai else self.prepare_share(state)
            if not preview:
                self.notice = "请按 R 生成预览，再核对并保存。"
                return
            if not preview.get("review_id") or (save_ai and not preview.get("ai_chat_text")):
                raise ValueError("未取得有效分享预览，请按 7 或 R 重新生成。")
            confirmed = self.review_share(preview, "ai_chat_text", save_ai=True) if save_ai else self.review_share(preview)
            if not confirmed:
                self.notice = "已取消导出，没有生成文件。"
                return
            path = self.manager.export(session_id=self.history_id or state.get("session_id"), fmt="ai" if save_ai else "zip",
                                       review_id=preview["review_id"], reviewed=True)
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
                self.setting = min(len(self.settings()) - 1, self.setting + 1)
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
