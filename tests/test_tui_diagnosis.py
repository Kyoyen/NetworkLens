import unittest
from unittest.mock import Mock, patch

from netlens.manager import present_history
from netlens.tui import TerminalUI, width
from tests.test_tui import Screen


class NarrowScreen(Screen):
    def getmaxyx(self):
        return 24, 80

    def addstr(self, y, x, text, attr=0):
        if x + width(text) >= 80 or not 0 <= y < 24:
            raise AssertionError("文字超出可见窗口")
        super().addstr(y, x, text, attr)


def observation():
    samples = []
    for index, code in enumerate([0, 60, 0]):
        samples.append({
            "timestamp": f"2026-12-01T12:0{index}:00+08:00",
            "fingerprint": {"DNS 解析器": ["旧地址" if index == 0 else "新地址"]},
            "probes": [dict(target="https://example.test/" + "很长的网址" * 3, route="no_explicit_proxy",
                            http_code=0 if code else 200, returncode=code, latency_ms=index * 10)],
        })
    return present_history({"samples": samples, "events": []})


class TerminalDiagnosisTest(unittest.TestCase):
    def setUp(self):
        self.screen = NarrowScreen()
        self.manager = Mock()
        self.ui = TerminalUI(self.screen, self.manager)
        self.ui.color = lambda _: 0

    def render(self, state):
        self.ui.draw(state)
        return "\n".join(text for text, _ in self.ui.rows(state, 75))

    def test_observation_at_80_columns(self):
        self.ui.action("6", {})
        text = self.render(observation())
        self.assertTrue(text.startswith("本次观察结论"))
        self.assertIn("连接时好时坏", text)
        self.assertIn("影响面", text)
        self.assertIn("66.7% · 1 轮 · 10/19", text)
        self.assertIn("疑似触发 12:01:00 · DNS 解析器", text)
        self.assertIn("完整时间线", text)

    def test_proxy_and_direct_comparison_keep_their_path_and_curl_result(self):
        target = "https://example.test/"
        proxy = dict(target=target, route="explicit_proxy", system_proxy_for_target=True, http_code=200, status="ok", returncode=0)
        direct = dict(target=target, route="no_explicit_proxy", http_code=0, status="error", returncode=35)
        sample = dict(summary=dict(title="经系统代理通过检查", level="ok"), probes=[direct, proxy])
        text = self.render({"samples": [sample]})
        self.assertIn("经系统代理通过检查", text)
        self.assertIn("未指定代理（对照）", text)
        self.assertIn("curl 35", text)
        self.assertIn("系统代理 · 完成 · HTTP 200", text)
        proxy.update(system_proxy_for_target=False, proxy_source="manual")
        text = self.render({"samples": [sample]})
        self.assertIn("手动对照代理", text)
        self.assertNotIn("未指定代理（对照）", text)

    def test_historical_observation_uses_selected_session(self):
        self.ui.history_id = "历史"
        self.ui.history_data = present_history({"samples": observation()["samples"][:1]})
        self.ui.action("6", {})
        text = self.render(self.ui.display_state(observation()))
        self.assertIn("已观察 1 轮，至少 3 轮后给出结论", text)
        self.assertNotIn("连接时好时坏", text)

    def test_start_monitor_opens_session_conclusion(self):
        self.ui.action("m", {})
        self.manager.start.assert_called_once()
        self.assertEqual(self.ui.page, 6)
        self.assertIn("已观察 0 轮，至少 3 轮后给出结论", self.render({}))

    @patch("netlens.tui.subprocess.run")
    def test_review_and_copy_selected_remedy_from_history(self, run):
        sample = observation()["samples"][1]
        second = dict(sample["remedies"][0], title="移除失效代理", commands=[
            dict(cmd="unset https_proxy", needs_admin=False, note="仅影响此终端")])
        sample["remedies"].append(second)
        self.ui.history_id = "历史"
        self.ui.history_data = {"samples": [sample]}
        live = observation()
        selected = self.ui.display_state(live)
        first = self.render(selected)
        for word in ("这是单次快照", "可以自己尝试的修复 1/2", "依据", "系统设置", "需要管理员密码",
                     "sudo sntp", "恢复方法", "验证方法"):
            self.assertIn(word, first)
        self.ui.action("]", live)
        self.assertIn("可以自己尝试的修复 2/2", self.render(selected))
        self.ui.action("Y", live)
        run.assert_called_once_with(["/usr/bin/pbcopy"], input="unset https_proxy", text=True, check=True, timeout=3)
        self.ui.action("[", live)
        self.assertIn("需要管理员密码", self.render(selected))

    @patch("netlens.tui.subprocess.run")
    def test_empty_remedy_keeps_clipboard_untouched(self, run):
        state = observation()
        self.assertNotIn("可以自己尝试的修复", self.render(state))
        self.ui.action("Y", state)
        run.assert_not_called()
