import re
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from netlens.manager import Manager
from netlens.report import _prepare_share, ai_chat_markdown, export_report, share_preview


DOMAIN = 'workspace.company.example'
DNS = '192.168.17.19'
NODE = '研发部专用节点'


def sample(index=0, code=0):
    timestamp = datetime(2026, 12, 1, tzinfo=timezone.utc) + timedelta(seconds=index * 30)
    return {
        'timestamp': timestamp.isoformat(),
        'probes': [
            {'target': f'https://{DOMAIN}/', 'route': 'no_explicit_proxy',
             'status': 'error' if code else 'ok', 'http_code': 0 if code else 200,
             'returncode': code, 'latency_ms': index + 10},
            {'target': 'https://other.example/', 'route': 'no_explicit_proxy',
             'status': 'ok', 'http_code': 200, 'returncode': 0, 'latency_ms': 20},
        ],
        'facts': [{'id': 'dns', 'label': 'DNS', 'value': DNS}],
        'fingerprint': {'DNS 解析器': [DNS]},
    }


class AiChatReportTest(unittest.TestCase):
    def test_single_round_is_self_contained_and_matches_preview(self):
        clean, preview, _ = _prepare_share({'samples': [sample()]})
        md = ai_chat_markdown(clean)
        self.assertEqual(md, preview['ai_chat_text'])
        self.assertEqual(md, clean['ai_chat_text'])
        self.assertIn('仅 1 轮快照', md)
        self.assertIn('用户未填写，请先询问出问题的 App、操作和时间', md)
        for other in ('evidence.json', '问题描述.txt', '求助报告.md', '分享内容说明.json',
                      'report.html', '搜索关键词.txt', '交给Agent.md'):
            self.assertNotIn(other, md)

    def test_multiple_rounds_include_conclusion_and_probe_rows(self):
        samples = [sample(0), sample(1, 28), sample(2)]
        clean, preview, _ = _prepare_share({'samples': samples})
        md = preview['ai_chat_text']
        self.assertIn(clean['session_assessment']['title'], md)
        self.assertIn(clean['session_assessment']['scope_explanation'], md)
        self.assertIn('成功率 66.7%', md)
        self.assertIn('时间 | 网址 | 路径 | HTTP | curl | 耗时', md)
        for row in samples:
            self.assertIn(row['timestamp'] + ' | ', md)

    def test_long_session_keeps_endpoints_failure_and_state_change(self):
        samples = [sample(i, 28 if i == 123 else 0) for i in range(200)]
        for row in samples[160:]:
            row['fingerprint']['DNS 解析器'] = ['192.168.17.20']
        md = share_preview({'samples': samples})['ai_chat_text']
        self.assertLessEqual(len(md), 15000)
        omitted = re.search(r'已省略 (\d+) 轮正常结果', md)
        self.assertIsNotNone(omitted)
        for i in (0, 123, 124, 160, 199):
            self.assertIn(samples[i]['timestamp'] + ' | ', md)
        shown = sum(s['timestamp'] + ' | ' in md for s in samples)
        self.assertEqual(shown + int(omitted[1]), len(samples))

    def test_default_and_full_privacy_profiles(self):
        row = sample()
        row['proxy_runtime'] = {'clients': [{'app': 'Stash', 'status': 'ok', 'mode': 'rule',
            'groups': [{'name': '节点选择', 'selected': NODE}]}]}
        data = {'samples': [row]}
        hidden = share_preview(data)['ai_chat_text']
        full = share_preview(data, {'include_domains': True, 'include_proxy_details': True})['ai_chat_text']
        for private in (DOMAIN, DNS, NODE):
            self.assertNotIn(private, hidden)
        self.assertIn('[策略或节点-', hidden)
        self.assertIn(DOMAIN, full)
        self.assertIn(NODE, full)
        self.assertNotIn(DNS, full)

    def test_remedy_command_and_administrator_label(self):
        clean, preview, _ = _prepare_share({'samples': [sample(code=60)]}, {'include_domains': True})
        cmd = 'sudo sntp -sS time.apple.com'
        self.assertTrue(any(c['cmd'] == cmd and c['needs_admin']
                            for r in clean['remedies'] for c in r['commands']))
        self.assertRegex(preview['ai_chat_text'], re.escape(cmd) + r'[^\n]*需要管理员')
        self.assertIn(clean['remedies'][0]['undo'], preview['ai_chat_text'])

    def test_redacted_remedy_command_is_not_emitted_as_runnable_code(self):
        clean, preview, _ = _prepare_share({'samples': [sample(code=6)]}, {'include_domains': True})
        md = preview['ai_chat_text']
        self.assertIn('命令参考（含脱敏代号', md)
        self.assertNotIn('命令：`networksetup -setdnsservers Wi-Fi [公网IP-', md)
        self.assertIn('禁止放入脱敏代号', md)
        self.assertIn('适用 / 需确认 / 不适用', md)

    def test_manager_ai_export_requires_both_review_fields_and_freezes_content(self):
        with tempfile.TemporaryDirectory() as folder:
            manager = Manager(folder, collector=lambda **kwargs: sample())
            self.addCleanup(manager.close)
            manager.collect()
            manager.worker.join(3)
            preview = manager.prepare_share()
            review = preview['review_id']
            for fields in ({}, {'reviewed': True}, {'review_id': review}, {'review_id': 'missing', 'reviewed': True}):
                with self.subTest(fields=fields), self.assertRaises(ValueError):
                    manager.export(fmt='ai', **fields)
            self.assertFalse((Path(folder) / 'exports').exists())
            manager.collector = lambda **kwargs: sample(1, 28)
            manager.collect()
            manager.worker.join(3)
            saved = manager.export(fmt='ai', review_id=review, reviewed=True)
            self.assertEqual(list((Path(folder) / 'exports').iterdir()), [saved])
            self.assertRegex(saved.name, r'^NetworkLens-AI对话-.*\.md$')
            self.assertEqual(saved.read_text(encoding='utf-8'), preview['ai_chat_text'])

    def test_zip_starts_with_reviewed_ai_brief_and_readme_names_it(self):
        data = {'samples': [sample()]}
        with tempfile.TemporaryDirectory() as folder:
            with zipfile.ZipFile(export_report(data, folder)) as package:
                self.assertEqual(package.namelist()[0], '交给AI对话.md')
                self.assertIn('交给AI对话.md', package.read('先读我.txt').decode().splitlines()[0])
                self.assertEqual(package.read('交给AI对话.md').decode(), share_preview(data)['ai_chat_text'])
