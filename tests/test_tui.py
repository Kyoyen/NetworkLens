import curses
import unittest
from pathlib import Path
from unittest.mock import Mock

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


class TUITest(unittest.TestCase):
    def setUp(self):
        self.screen = Screen()
        self.manager = Mock()
        self.ui = TerminalUI(self.screen, self.manager)
        self.ui.color = lambda _: 0
        self.ui.exported = Mock()

    def text(self, state):
        return "\n".join(line for line, _ in self.ui.rows(state, 95))

    def test_empty_export_is_blocked(self):
        self.ui.action("e", dict(samples=[], session_id="live"))
        self.manager.export.assert_not_called()
        self.assertIn("先按 C", self.ui.notice)

    def test_export_uses_selected_history_and_checks_its_samples(self):
        self.ui.history_id = "old"
        self.ui.history_data = dict(samples=[])
        self.ui.action("e", dict(samples=[snapshot()], session_id="live"))
        self.manager.export.assert_not_called()
        self.ui.history_data = dict(samples=[snapshot()])
        self.manager.export.return_value = Path("/tmp/old.zip")
        self.ui.action("e", dict(samples=[], session_id="live"))
        self.manager.export.assert_called_once_with(session_id="old", fmt="zip")

    def test_overview_is_compact_and_only_has_first_issue(self):
        state = dict(samples=[snapshot()], events=[dict(title=f"事件{i}", detail="细节", timestamp="2026-11-16T12:00:00") for i in range(10)])
        text = self.text(state)
        self.assertIn("优先问题", text)
        self.assertIn("example.com", text)
        self.assertIn("HTTP 403", text)
        self.assertIn("事件5", text)
        self.assertIn("事件9", text)
        for excluded in ("长配置", "配置解释", "旧说明", "第二项步骤", "请求完整说明", "长检查范围", "事件4"):
            self.assertNotIn(excluded, text)
        self.assertLess(len(text.splitlines()), 30)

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


if __name__ == "__main__":
    unittest.main()
