import unittest
from unittest.mock import Mock, patch

from netlens.tui import TerminalUI, width
from tests.test_tui import Screen, safe_preview, snapshot


class AIShareTerminalTest(unittest.TestCase):
    def setUp(self):
        self.screen = Screen()
        self.screen.getmaxyx = lambda: (24, 80)
        self.manager = Mock()
        self.preview = dict(safe_preview(), ai_chat_text="交给 AI 的已脱敏全文\n")
        self.manager.prepare_share.return_value = self.preview
        self.ui = TerminalUI(self.screen, self.manager)
        self.ui.color = lambda _: 0
        self.state = {"samples": [snapshot()], "session_id": "live"}
        self.ui.action("7", self.state)

    def displayed(self):
        return "\n".join(line for line, _ in self.ui.rows(self.state, 75))

    @patch("netlens.tui.subprocess.run")
    def test_preset_invalidates_ai_copy_and_save(self, run):
        self.assertIn("隐私导出（默认）", self.displayed())
        self.ui.action("v", self.state)
        self.assertIn("完整导出 · 发给自己的 AI", self.displayed())
        self.assertIn("域名和节点名会出现在文件里", self.displayed())
        self.ui.action("f", self.state)
        self.ui.action("w", self.state)
        self.manager.export.assert_not_called()
        run.assert_not_called()
        self.ui.action("r", self.state)
        options = self.manager.prepare_share.call_args.kwargs["options"]
        self.assertTrue(options["include_domains"] and options["include_proxy_details"])
        self.assertFalse(options["include_connections"] or options["include_raw"] or options["include_notes"])
        self.ui.action("v", self.state)
        self.assertIn("隐私导出（默认）", self.displayed())
        self.assertFalse(any(self.ui.share_options.values()))

    def test_custom_options_and_context_survive_appropriate_changes(self):
        self.ui.prompt = Mock(return_value="操作失败")
        self.ui.action("i", self.state)
        self.assertIn("隐私导出（默认）", self.displayed())
        for key in ("d", "k", "t", "x", "o"):
            self.ui.action(key, self.state)
            self.assertIn("自定义", self.displayed())
        self.ui.action("v", self.state)
        self.assertEqual(self.ui.share_options["context"], "操作失败")
        self.assertFalse(self.ui.share_options["include_raw"])

    @patch("netlens.tui.subprocess.run")
    def test_copy_uses_exact_reviewed_ai_text(self, run):
        self.screen.keys = ["\x1b"]
        self.ui.action("f", self.state)
        run.assert_not_called()
        self.screen.keys = ["Y"]
        self.ui.action("f", self.state)
        run.assert_called_once_with(["/usr/bin/pbcopy"], input=self.preview["ai_chat_text"], text=True,
                                    check=True, timeout=3)
        self.manager.prepare_share.assert_called_once()
        self.assertIn("交给 AI 的已脱敏全文", "\n".join(self.screen.text))

    def test_save_uses_frozen_preview_and_displays_full_path(self):
        path = "/本机目录/" + "排查记录" * 12 + "/NetworkLens-AI对话.md"
        self.manager.export.return_value = path
        self.screen.keys = ["\x1b"]
        self.ui.action("w", self.state)
        self.manager.export.assert_not_called()
        self.screen.keys = ["Y", "\n"]
        self.ui.action("w", self.state)
        self.manager.export.assert_called_once_with(session_id="live", fmt="ai", reviewed=True,
                                                   review_id=self.preview["review_id"])
        self.manager.prepare_share.assert_called_once()
        self.assertIn(path, "".join(self.screen.text))
        self.assertTrue(all(width(line) < 80 for line in self.screen.text))
        self.assertIn(path, self.ui.notice)

    @patch("netlens.tui.subprocess.run")
    def test_missing_review_id_blocks_copy_and_save(self, run):
        self.preview.pop("review_id")
        for key in ("f", "w"):
            with self.assertRaisesRegex(ValueError, "有效分享预览"):
                self.ui.action(key, self.state)
        self.manager.export.assert_not_called()
        run.assert_not_called()
