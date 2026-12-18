import unittest
from unittest.mock import Mock, patch

from netlens import reproduction
from netlens.tui import TerminalUI, width


class ReplayUI(unittest.TestCase):
    def setUp(self):
        self.screen = Mock()
        self.screen.getmaxyx.return_value = (24, 80)
        self.manager = Mock()
        self.state = dict(samples=[{"timestamp": "12:00"}])
        self.manager.state.return_value = self.state
        self.ui = TerminalUI(self.screen, self.manager)
        self.ui.color = lambda _: 0
        self.ui.share_preview = {"review_id": "old"}
        self.form = dict(app="Mail", operation="登录", symptom="转圈", target="https://example.com/", change="热点")
        self.case = reproduction.new_case(None, self.form)

    def draw(self):
        self.screen.addstr.reset_mock()
        self.ui.draw(self.ui.display_state(self.state))
        lines = []
        for call in self.screen.addstr.call_args_list:
            y, x, text, _ = call.args
            self.assertLess(y, 24)
            self.assertLess(x + width(text), 80)
            lines.append(text)
        return "\n".join(lines)

    def key(self, key):
        self.ui.action(key, self.state)

    def test_confirmed_recovery_replaces_recheck_guidance_only(self):
        issues = [dict(id="app_check", title="请验证原来失败的操作"),
                  dict(id="app_proxy_hint", title="核对代理设置")]
        self.state["samples"][0]["assessment"] = dict(issues=issues, snapshot_note="改用持续观察")
        self.assertIn("请验证原来失败的操作", self.draw())
        self.case["status"] = "completed"
        self.case["attempts"][0]["outcome"] = "success"
        self.state["reproduction"] = reproduction.present(self.case)
        for page in "15":
            self.key(page)
            text = self.draw()
            self.assertIn("保留当前设置", text)
            self.assertNotIn("请验证原来失败的操作", text)
            self.assertNotIn("核对代理设置", text)
            self.assertNotIn("改用持续观察", text)
        self.assertEqual(len(issues), 2)
        issues.append(dict(id="certificate", title="证书校验失败"))
        self.assertIn("证书校验失败", self.draw())

    def test_quick(self):
        self.assertIn("已恢复", self.draw())
        for key, outcome in (("S", "success"), ("O", "occasional")):
            self.key(key)
            self.manager.finish_reproduction.assert_called_with(dict(outcome=outcome))
            self.assertFalse(self.ui.share_preview)

    @patch("netlens.tui.curses.curs_set")
    def test_form_and_feedback(self, cursor):
        self.screen.get_wch.side_effect = ["\x1b"]
        self.key("F")
        self.manager.start_reproduction.assert_not_called()
        self.screen.get_wch.side_effect = list("\n".join(self.form.values()) + "\n")
        self.key("F")
        self.manager.start_reproduction.assert_called_once_with(self.form)
        self.assertFalse(self.ui.share_preview)
        self.assertEqual(self.ui.page, 9)
        self.state.update(busy=True, reproduction=dict(self.case, remaining_seconds=53))
        self.assertIn("剩余 53 秒", self.draw())
        self.key("7")
        self.manager.prepare_share.assert_not_called()
        self.key("9")
        self.screen.get_wch.side_effect = list("403\n")
        self.key("F")
        self.manager.finish_reproduction.assert_called_with(dict(outcome="failure", error="403"))
        for key, outcome in (("X", "cancelled"), ("S", "success")):
            self.key(key)
            self.manager.finish_reproduction.assert_called_with(dict(outcome=outcome, error=""))
        self.state["reproduction"]["status"] = "finishing"
        self.assertIn("正在采集操作后", self.draw())
        self.manager.finish_reproduction.reset_mock()
        self.key("S")
        self.manager.finish_reproduction.assert_not_called()

    @patch("netlens.tui.curses.curs_set")
    def test_expiry_during_error_input(self, cursor):
        self.state.update(busy=True, reproduction=dict(self.case, remaining_seconds=1, references=[]))
        self.key("9")
        self.assertIn("没有其他可用网址", self.draw())
        self.manager.state.return_value = dict(reproduction=dict(self.case, status="timeout"))
        self.key("F")
        self.manager.finish_reproduction.assert_not_called()
        self.assertIn("未提交", self.ui.notice)

    def test_results_retry_and_history(self):
        self.key("9")
        self.case["attempts"][0].update(samples=[dict(phase="before", probes=[
            dict(target=self.form["target"], route="no_explicit_proxy", http_code=403)])])
        for status, label in (("timeout", "超时未反馈"), ("cancelled", "已取消")):
            self.case["status"] = self.case["attempts"][0]["outcome"] = status
            self.state["reproduction"] = reproduction.present(self.case)
            text = self.draw()
            for expected in (label, "下一步", "操作前", "HTTP 403", "热点", "再次验证"):
                self.assertIn(expected, text)
        self.ui.prompt = Mock(side_effect=lambda title, initial: initial)
        self.key("F")
        self.manager.start_reproduction.assert_called_once_with(dict(self.form, change=""))
        self.ui.history_id = "past"
        self.ui.history_data = dict(samples=[{"timestamp": "old"}], reproduction_history=[
            dict(self.state["reproduction"], app="Archive")])
        self.assertIn("Archive", self.draw())
        self.assertNotIn("Mail", self.draw())
        self.assertIn("只读", self.draw())
        for key in "FSOX":
            self.key(key)
        self.manager.start_reproduction.assert_called_once()
        self.manager.finish_reproduction.assert_not_called()
