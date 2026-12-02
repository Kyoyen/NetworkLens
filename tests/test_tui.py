import curses
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from netlens.tui import TerminalUI, history_label, tui_text


class Screen:
    def __init__(self):
        self.text = []
        self.keys = ["\n"]

    def getmaxyx(self):
        return 24, 100

    def erase(self):
        pass

    def refresh(self):
        pass

    def addstr(self, y, x, text, attr=0):
        self.text.append(text)

    def get_wch(self):
        return self.keys.pop(0)


def snapshot():
    return dict(timestamp="2026-11-16T12:00:00+08:00", duration_ms=1000,
                summary=dict(title="一个网址需要查看", level="warn", detail="请按说明检查。"),
                assessment=dict(scope="长检查范围", issues=[
                    dict(title="优先问题", level="error", observed="原始观察", meaning="问题含义",
                         steps=[dict(action="点「再次检查」，打开侧栏「原始信息」。", expected="核对错误。")]),
                    dict(title="第二问题", level="warn", steps=[dict(action="第二项步骤", expected="第二项结果")])]),
                facts=[dict(label="长配置", value="配置值", explanation="配置解释" * 100)],
                findings=[dict(title="旧说明", explanation="旧说明解释" * 100)],
                probes=[dict(target="https://example.com/path", route="no_explicit_proxy", status="warn", http_code=403,
                             latency_ms=125, detail="请求完整说明" * 100)],
                evidence=[dict(label="原始命令", command="example", output="点「再次检查」")])


def safe_preview():
    return dict(search_text="macOS curl 28 请求超时", question_text="我的 Mac 在这一时段出现请求超时，请帮助区分网络与代理问题。",
                agent_prompt="请先读交给Agent.md，再核对结构化检查记录；缺少代理规则和 App 内部请求。",
                preview_text="安全摘要，不含原始输出。", review_id="review-old",
                scope=dict(started="2026-11-16T12:00:00+08:00", ended="2026-11-16T12:05:00+08:00", sample_count=3),
                privacy=dict(included=["脱敏结构化检查与变化"], removed=["域名、路径、设备标识", "原始命令输出与备注"],
                             warnings=["请核对问题描述再分享"]))


class TUITest(unittest.TestCase):
    def setUp(self):
        self.screen = Screen()
        self.manager = Mock()
        self.ui = TerminalUI(self.screen, self.manager)
        self.ui.color = lambda _: 0
        self.ui.exported = Mock()
        self.ui.review_share = Mock(return_value=True)
        self.manager.prepare_share.return_value = safe_preview()

    def text(self, state):
        return "\n".join(line for line, _ in self.ui.rows(state, 95))

    def test_empty_export_is_blocked(self):
        self.ui.action("e", dict(samples=[], session_id="live"))
        self.manager.export.assert_not_called()
        self.assertIn("先按 C", self.ui.notice)

    def test_sixth_target_and_settings_after_it_are_editable(self):
        self.assertEqual(self.ui.options["targets"], [
            "https://www.baidu.com/", "https://www.apple.com/", "https://github.com/",
            "https://www.google.com/", "https://chatgpt.com/"])
        self.ui.action("4", {})
        for _ in range(5):
            self.ui.action(curses.KEY_DOWN, {})
        self.assertEqual(self.ui.settings()[self.ui.setting][0], "目标 6")
        with patch.object(self.ui, "prompt", side_effect=["https://sixth.test/", "http://localhost:7897", "45", "300"]):
            for _ in range(4):
                self.ui.action("\n", {})
                self.ui.action(curses.KEY_DOWN, {})
        self.ui.action("\n", {})
        self.assertEqual(self.ui.options["targets"][-1], "https://sixth.test/")
        self.assertEqual(len(self.ui.options["targets"]), 6)
        self.assertEqual(self.ui.options["extra_proxy"], "http://localhost:7897")
        self.assertEqual((self.ui.options["interval"], self.ui.options["duration"]), (45, 300))
        self.assertTrue(self.ui.options["include_logs"])

    def test_export_uses_selected_history_and_checks_its_samples(self):
        self.ui.history_id = "old"
        self.ui.history_data = dict(samples=[])
        self.ui.action("e", dict(samples=[snapshot()], session_id="live"))
        self.manager.export.assert_not_called()
        self.ui.history_data = dict(samples=[snapshot()])
        self.manager.export.return_value = Path("/tmp/old.zip")
        self.ui.action("e", dict(samples=[], session_id="live"))
        self.manager.prepare_share.assert_called_once_with(session_id="old", options={})
        self.manager.export.assert_called_once_with(session_id="old", fmt="zip", review_id="review-old", reviewed=True)

    def test_overview_is_compact_and_only_has_first_issue(self):
        state = dict(samples=[snapshot()], events=[dict(title=f"事件{i}", detail="细节", timestamp="2026-11-16T12:00:00") for i in range(10)])
        text = self.text(state)
        self.assertIn("优先问题", text)
        self.assertIn("example.com", text)
        self.assertIn("HTTP 403", text)
        self.assertIn("未指定代理", text)
        self.assertNotIn("系统/VPN", text)
        self.assertIn("事件5", text)
        self.assertIn("事件9", text)
        for excluded in ("长配置", "配置解释", "旧说明", "第二项步骤", "请求完整说明", "长检查范围", "事件4"):
            self.assertNotIn(excluded, text)
        self.assertLess(len(text.splitlines()), 32)

    def test_details_paginate_issues(self):
        self.ui.action("5", {})
        self.ui.action("]", {})
        text = self.text(dict(samples=[snapshot()]))
        self.assertIn("排查详情 2/2", text)
        self.assertIn("第二项步骤", text)
        self.assertNotIn("优先问题", text)
        self.ui.action("[", {})
        self.assertIn("原始观察", self.text(dict(samples=[snapshot()])))

    def test_raw_page_preserves_evidence_and_configuration(self):
        self.ui.page = 2
        text = self.text(dict(samples=[snapshot()]))
        self.assertIn("配置解释", text)
        self.assertIn("旧说明解释", text)
        self.assertIn("请求完整说明", text)
        self.assertIn("点「再次检查」", text)

    def test_full_timeline_retains_older_events(self):
        self.ui.page = 6
        text = self.text(dict(events=[dict(title=f"事件{i}", detail="完整细节") for i in range(10)]))
        self.assertIn("事件0", text)
        self.assertIn("事件9", text)

    def test_history_labels_explain_type_status_and_conclusion(self):
        item = dict(id="opaque-id", started="2026-11-16T12:00:00+08:00", kind="observation", count=12,
                    attention_count=3, headline="example.com 请求超时")
        context, headline = history_label(item)
        self.assertIn("持续观察", context)
        self.assertIn("3 次需查看", context)
        self.assertIn("12 次", context)
        self.assertNotIn("opaque-id", context)
        self.assertEqual(headline, "example.com 请求超时")
        self.manager.sessions.return_value = [item]
        self.manager.history.return_value = dict(samples=[snapshot()])
        self.ui.choose_history()
        rendered = "\n".join(self.screen.text)
        self.assertIn("持续观察", rendered)
        self.assertIn("example.com 请求超时", rendered)
        self.assertEqual(self.ui.history_id, "opaque-id")

    def test_shared_gui_steps_map_to_keyboard_commands(self):
        original = "打开侧栏「持续观察」并开始观察，在故障发生时填写现象。打开「检查设置」，再点「再次检查」。请在侧栏「原始信息」查看具体命令。"
        translated = tui_text(original)
        for key in ("按 M", "按 N", "按 4", "按 C", "按 2"):
            self.assertIn(key, translated)
        self.assertNotIn("侧栏", translated)
        self.assertNotIn("点「", translated)
        self.assertEqual(tui_text("打开 Mac 系统设置，点击 Wi-Fi。"), "打开 Mac 系统设置，点击 Wi-Fi。")

    def test_history_c_returns_live_and_collects(self):
        self.ui.history_id = "old"
        self.ui.action("c", dict(busy=False, monitoring=False))
        self.assertIsNone(self.ui.history_id)
        self.manager.collect.assert_called_once()

    def test_help_search_does_not_use_single_character_or_matching(self):
        self.ui.page = 3
        self.ui.help_query = "DNS"
        text = self.text({})
        self.assertIn("DNS", text)
        self.assertNotIn("带到另一台设备求助", text)
        self.ui.help_query = "不存在的完整关键词"
        self.assertIn("没有匹配内容", self.text({}))

    def test_share_page_uses_safe_text_not_sample_raw_output(self):
        data = snapshot()
        data["evidence"][0]["output"] = "private-original.example.com secret local log"
        self.ui.action("7", dict(samples=[data], session_id="live"))
        text = self.text(dict(samples=[data]))
        self.assertIn("macOS curl 28 请求超时", text)
        self.assertIn("我的 Mac", text)
        self.assertIn("共 3 次检查", text)
        self.assertIn("report.html", text)
        self.assertNotIn("private-original", text)
        self.assertNotIn("secret local log", text)

    def test_cancel_export_does_not_write(self):
        self.ui.review_share.return_value = False
        self.ui.action("e", dict(samples=[snapshot()], session_id="live"))
        self.manager.prepare_share.assert_called_once_with(session_id="live", options={})
        self.manager.export.assert_not_called()
        self.assertIn("没有生成文件", self.ui.notice)

    def test_missing_review_token_never_uses_unreviewed_export(self):
        preview = safe_preview()
        preview.pop("review_id")
        self.manager.prepare_share.return_value = preview
        with self.assertRaises(ValueError):
            self.ui.action("e", dict(samples=[snapshot()], session_id="live"))
        self.manager.export.assert_not_called()

    def test_actual_review_dialog_requires_explicit_y(self):
        self.screen.keys = ["\n", "\x1b"]
        self.assertFalse(TerminalUI.review_share(self.ui, safe_preview()))
        self.screen.keys = ["Y"]
        self.assertTrue(TerminalUI.review_share(self.ui, safe_preview()))
        self.assertIn("分享前核对", "\n".join(self.screen.text))

    @patch("netlens.tui.subprocess.run")
    def test_search_copy_is_explicit_and_only_uses_safe_text(self, execute):
        self.ui.action("7", dict(samples=[snapshot()], session_id="live"))
        execute.assert_not_called()
        self.ui.action("s", dict(samples=[snapshot()], session_id="live"))
        execute.assert_called_once_with(["/usr/bin/pbcopy"], input=safe_preview()["search_text"], text=True, check=True, timeout=3)
        self.assertIn("搜索引擎", self.ui.notice)

    @patch("netlens.tui.subprocess.run")
    def test_question_copy_requires_review_and_can_be_cancelled(self, execute):
        self.ui.page = 7
        self.ui.review_share.return_value = False
        self.ui.action("p", dict(samples=[snapshot()], session_id="live"))
        execute.assert_not_called()
        self.ui.review_share.assert_called_once_with(self.manager.prepare_share.return_value, "question_text")
        self.ui.review_share.return_value = True
        self.ui.action("p", dict(samples=[snapshot()], session_id="live"))
        self.assertEqual(execute.call_args.kwargs["input"], safe_preview()["question_text"])
        self.assertIn("协助排查的人", self.ui.notice)

    def test_raw_view_and_first_use_explain_sharing_limits(self):
        initial = self.text({})
        self.assertIn("节点服务器配置和 App 内部请求", initial)
        self.ui.page = 2
        self.assertIn("请勿直接外发", self.text(dict(samples=[snapshot()])))

    def test_real_manager_report_preview_cancel_and_confirm_export(self):
        from netlens.manager import Manager
        with tempfile.TemporaryDirectory() as directory:
            manager = Manager(directory, collector=lambda **_: snapshot())
            try:
                manager.collect()
                manager.worker.join(timeout=3)
                self.assertFalse(manager.busy)
                ui = TerminalUI(self.screen, manager)
                ui.exported = Mock()
                ui.action("7", manager.state())
                self.assertTrue(ui.share_preview["review_id"])
                self.assertIn("HTTP 403", ui.share_preview["search_text"])
                self.assertNotIn("example.com", ui.share_preview["question_text"])
                self.screen.keys = ["\x1b"]
                ui.action("e", manager.state())
                self.assertEqual(list(Path(directory).glob("exports/*.zip")), [])
                self.screen.keys = ["Y"]
                ui.action("e", manager.state())
                ui.exported.assert_called_once()
                archive = Path(ui.exported.call_args.args[0])
                self.assertTrue(archive.is_file())
                with zipfile.ZipFile(archive) as package:
                    self.assertIn("report.html", package.namelist())
                    self.assertIn("交给Agent.md", package.namelist())
                    self.assertNotIn("example.com", package.read("report.html").decode("utf-8"))
            finally:
                manager.close()

    def test_proxy_page_separates_selected_group_from_actual_hit(self):
        sample = snapshot()
        sample["proxy_runtime"] = dict(captured_at="2026-11-16T16:00:00+08:00", limitations=["仅覆盖当前连接"], clients=[
            dict(app="Stash", status="ok", source="本机只读控制接口", mode="rule",
                 groups=[dict(name="策略A", type="Selector", selected="选择节点A")],
                 connections=[dict(host="private.example", destination_ip="192.0.2.1", destination_port="443", network="tcp",
                                   rule="DomainSuffix", rule_payload="private.example", chains=["实际节点B", "策略B"], start="2026-11-16T15:59:00")])])
        self.ui.action("8", {})
        text = self.text(dict(samples=[sample]))
        self.assertIn("规则模式", text)
        self.assertIn("策略组当前选择", text)
        self.assertIn("选择节点A", text)
        self.assertNotIn("private.example", text)
        self.ui.action("v", {})
        text = self.text(dict(samples=[sample]))
        self.assertIn("实际连接 1/1", text)
        self.assertIn("实际节点B", text)
        self.assertIn("DomainSuffix", text)
        self.assertIn("请勿直接外发", text)
        self.assertNotIn("选择节点A", text)
        self.assertIn("所属 App", text)

    def test_proxy_read_failure_keeps_manual_steps_and_no_connection_limit(self):
        sample = snapshot()
        sample["proxy_runtime"] = dict(clients=[dict(app="Test", status="unknown", reason="控制端口未响应",
                                                       manual_steps=["到代理软件查看连接页"], groups=[], connections=[])])
        self.ui.page = 8
        text = self.text(dict(samples=[sample]))
        self.assertIn("控制端口未响应", text)
        self.assertIn("手动查看：到代理软件查看连接页", text)
        self.ui.action("v", {})
        self.assertIn("已结束的短连接可能未返回", self.text(dict(samples=[sample])))

    def test_unknown_listener_precedes_running_client_and_has_manual_steps(self):
        owner = dict(app="custom-proxy-core", running=True, status="unsupported", listener_ports=[7897],
                     listener_processes=["custom-proxy-core"], reason="已检测到本机代理监听进程。",
                     manual_steps=["在软件内核对连接日志。"])
        record = snapshot()
        record["proxy_runtime"] = dict(clients=[dict(app="Tailscale", running=True, status="unsupported"), owner])
        state = dict(samples=[record])
        overview = self.text(state)
        self.assertIn("本机代理软件：custom-proxy-core · 监听端口 7897", overview)
        self.assertNotIn("未取得代理运行状态", overview)
        self.ui.action("8", state)
        for view in ("groups", "connections"):
            self.ui.proxy_view = view
            detail = self.text(state)
            self.assertIn("custom-proxy-core · 监听端口 7897 · 控制接口未适配", detail)
            self.assertIn("手动查看：在软件内核对连接日志。", detail)
            self.assertNotIn("策略组当前选择 · 0 组", detail)
            self.assertNotIn("已结束的短连接可能未返回", detail)

    def test_verified_controller_shows_owner_process_separately_from_client_name(self):
        sample = snapshot()
        sample["proxy_runtime"] = dict(clients=[dict(app="Clash Verge Rev", status="ok", running=True,
            mode="rule", listener_ports=[7897], listener_processes=["verge-mihomo"],
            reason="verge-mihomo 正在监听系统代理端口 7897。", groups=[], connections=[], connection_count=0)])
        overview = self.text(dict(samples=[sample]))
        self.assertIn("Clash Verge Rev · 监听端口 7897 · verge-mihomo · 规则模式", overview)
        sample["proxy_runtime"]["clients"].append(dict(app="custom-proxy-core", status="unsupported",
            running=True, listener_ports=[3128], listener_processes=["custom-proxy-core"]))
        self.assertIn("custom-proxy-core · 监听端口 3128", self.text(dict(samples=[sample])))
        self.ui.page = 8
        detail = self.text(dict(samples=[sample]))
        self.assertIn("Clash Verge Rev · 监听端口 7897 · 已读取 · 规则模式", detail)
        self.assertIn("verge-mihomo 正在监听系统代理端口 7897", detail)

    def test_overview_g_saves_manual_proxy_and_displays_source(self):
        self.assertIn("按 G 手动补充", self.text({}))
        self.ui.prompt = Mock(side_effect=["Stash", "pac", "东京", "DOMAIN,example.test"])
        self.ui.action("G", {})
        manual = dict(software="Stash", mode="pac", node="东京", rule="DOMAIN,example.test")
        self.manager.set_manual_proxy.assert_called_once_with(manual)
        text = self.text(dict(manual_proxy=manual))
        for value in ("手动补充", *manual.values()):
            self.assertIn(value, text)
        self.assertIn("已保存", self.ui.notice)

    def test_manual_proxy_cancel_and_credential_error_are_safe(self):
        self.ui.prompt = Mock(side_effect=["Stash", None])
        self.ui.action("g", {})
        self.manager.set_manual_proxy.assert_not_called()
        self.manager.set_manual_proxy.side_effect = ValueError("请移除凭据、密钥或订阅链接。")
        self.ui.prompt.side_effect = ["Stash", "rule", "vmess://private", ""]
        self.ui.action("g", {})
        self.assertIn("请移除凭据", self.ui.notice)
        self.assertNotIn("vmess", self.ui.notice)

    def test_history_uses_its_own_manual_proxy_and_settings_load_at_startup(self):
        prefs = dict(targets=["https://example.test/"], extra_proxy="http://127.0.0.1:7890",
                     interval=45, duration=120, include_logs=True)
        self.manager.state.return_value = dict(prefs=prefs)
        ui = TerminalUI(self.screen, self.manager)
        self.assertEqual(ui.options, prefs)
        ui.action("c", {})
        self.manager.collect.assert_called_once_with(prefs)
        ui.history_id = "old"
        ui.history_data = dict(manual_proxy=dict(software="Shadowrocket"))
        viewed = ui.display_state(dict(manual_proxy=dict(software="Stash")))
        self.assertEqual(viewed["manual_proxy"], dict(software="Shadowrocket"))
        ui.action("g", {})
        self.manager.set_manual_proxy.assert_not_called()
        self.assertIn("返回实时", ui.notice)
        ui.action("8", {})
        ui.action("v", {})
        ui.action("g", {})
        self.assertEqual(ui.proxy_view, "groups")

    @patch("netlens.tui.subprocess.run")
    def test_share_options_invalidate_review_until_regenerated(self, execute):
        state = dict(samples=[snapshot()], session_id="live")
        self.ui.action("7", state)
        self.ui.action("d", state)
        self.ui.action("k", state)
        self.assertEqual(self.ui.share_preview, {})
        self.assertTrue(self.ui.share_dirty)
        self.ui.action("s", state)
        self.ui.action("e", state)
        execute.assert_not_called()
        self.manager.export.assert_not_called()
        self.ui.action("r", state)
        self.manager.prepare_share.assert_called_with(session_id="live", options={"include_domains": True, "include_connections": True})
        self.assertFalse(self.ui.share_dirty)
        self.ui.action("e", state)
        self.manager.export.assert_called_once_with(session_id="live", fmt="zip", review_id="review-old", reviewed=True)

    def test_share_context_and_notes_choices_reach_preview(self):
        state = dict(samples=[snapshot()], session_id="live")
        self.ui.page = 7
        self.ui.prompt = Mock(return_value="切换 Wi-Fi 后 App 请求失败")
        self.ui.action("i", state)
        self.ui.action("o", state)
        self.ui.action("x", state)
        self.ui.action("r", state)
        self.manager.prepare_share.assert_called_with(session_id="live", options={"context": "切换 Wi-Fi 后 App 请求失败", "include_notes": True, "include_raw": True})

    @patch("netlens.tui.subprocess.run", side_effect=FileNotFoundError("pbcopy"))
    def test_clipboard_failure_has_local_fallback(self, execute):
        self.ui.page = 7
        self.ui.share_preview = safe_preview()
        with self.assertRaisesRegex(RuntimeError, "第 7 页查看全文"):
            self.ui.action("s", dict(samples=[snapshot()]))


if __name__ == "__main__":
    unittest.main()
