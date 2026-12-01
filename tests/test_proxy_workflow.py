"""用同一组探测贯穿采集、历史徽章、会话和两档分享。"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netlens.collector import DEFAULT_TARGETS, collect, parse_proxy, system_proxy_for_target
from netlens.manager import Manager
from netlens.report import _prepare_share


CONFIG = """<dictionary> {
  ExceptionsList : <array> {
    0 : *.internal.example
    1 : 192.0.2.0/24
    2 : private-intranet-name
  }
  ExcludeSimpleHostnames : 1
  HTTPEnable : 1
  HTTPProxy : 127.0.0.1
  HTTPPort : 8000
  HTTPSEnable : 1
  HTTPSProxy : 127.0.0.1
  HTTPSPort : 7897
}"""
OLD_DEFAULTS = ['https://www.apple.com/', 'https://www.baidu.com/', 'https://chatgpt.com/']


def collect_fixture():
    def run(item, **kwargs):
        key, label, cmd = item
        output = CONFIG if key == 'proxy' else ''
        rc = 0
        if cmd[0] == '/usr/bin/curl':
            target = cmd[-1]
            proxy = cmd[cmd.index('--proxy') + 1]
            if not proxy:
                rc = {'https://www.google.com/': 35, 'https://chatgpt.com/': 28}.get(target, 0)
            output = ('000' if rc else '200') + '\t0.10'
        return dict(id=key, label=label, command=' '.join(cmd), output=output, error='',
                    status='unknown' if rc else 'ok', returncode=rc, duration_ms=1)

    with patch('netlens.collector.run_command', side_effect=run), \
         patch('netlens.proxy_runtime.collect_proxy_runtime', return_value={'clients': []}):
        return collect([*DEFAULT_TARGETS, 'http://public.example/'])


class ProxyWorkflowTests(unittest.TestCase):
    def test_protocol_exceptions_pac_and_scoped_configuration(self):
        fields = parse_proxy(CONFIG.replace('  HTTPEnable', '  __SCOPED__ : <dictionary> {\n'
                                            '    en0 : <dictionary> {\n      SOCKSEnable : 1\n    }\n  }\n  HTTPEnable'))
        self.assertNotIn('SOCKSEnable', fields)
        self.assertEqual(system_proxy_for_target(fields, 'https://public.example/'), 'http://127.0.0.1:7897')
        self.assertEqual(system_proxy_for_target(fields, 'http://public.example/'), 'http://127.0.0.1:8000')
        for host in ('one.internal.example', '192.0.2.24', 'intranet'):
            self.assertFalse(system_proxy_for_target(fields, f'https://{host}/'))
        for unsupported in ({'ProxyAutoConfigEnable': '1'}, {'HTTPSProxy': 'remote.example'}, {'HTTPSEnable': '0'}):
            self.assertFalse(system_proxy_for_target({**fields, **unsupported}, 'https://public.example/'))

    def test_system_route_evidence_across_collection_history_and_export(self):
        row = collect_fixture()
        self.assertEqual(row['summary']['level'], 'ok')
        self.assertTrue(all(f['level'] != 'error' for f in row['findings']))
        proxied = [p for p in row['probes'] if p['route'] == 'explicit_proxy']
        self.assertEqual(len(proxied), 6)
        for p in proxied:
            self.assertTrue(p.pop('system_proxy_for_target'))
            self.assertTrue(p['proxy_address'].endswith('7897' if p['target'].startswith('https:') else '8000'))
        # 模拟升级前保存的快照。单轮结论和衍生发现要重算，原始 JSONL 不动。
        row['summary'] = {'title': '旧的超时警告', 'level': 'warn', 'detail': ''}
        row['findings'].append({'title': '部分网站测试失败，未收到 HTTP 响应', 'level': 'error'})
        with tempfile.TemporaryDirectory() as directory, patch('netlens.manager.detect_local_proxies', return_value={}):
            manager = Manager(directory, collector=lambda **_: row)
            self.addCleanup(manager.close)
            for _ in range(3):
                manager.collect()
                manager.worker.join(3)
            original = manager._path().read_bytes()
            state = manager.state()
            record = state['sessions'][0]
            self.assertEqual(record['attention_count'], 0)
            self.assertEqual(record['headline'], record['summary']['title'])
            self.assertEqual(record['summary']['level'], 'ok')
            history = manager.history()
            self.assertEqual(history['session_assessment']['pattern'], 'stable_ok')
            shown = history['samples'][-1]
            self.assertFalse(any(f['level'] == 'error' for f in shown['findings']))
            self.assertNotIn('check_clock', [r['id'] for r in shown['remedies']])
            for include in (True, False):
                clean, preview, _ = _prepare_share({'samples': [row] * 3}, {'include_domains': include})
                assessment = clean['session_assessment']
                self.assertEqual((assessment['pattern'], assessment['level']), ('stable_ok', 'ok'))
                self.assertEqual(sum(t['fail_count'] for t in assessment['targets'].values()), 6)
                md = preview['ai_chat_text']
                self.assertIn(shown['summary']['title'], md)
                self.assertIn('未指定代理（对照）', md)
                self.assertIn(' | 35 | ', md)
                self.assertNotIn('sntp -sS', md)
                self.assertNotIn('curl 35', preview['search_text'])
                self.assertNotIn('private-intranet-name', preview['preview_text'])
                self.assertEqual('chatgpt.com' in md, include)
            self.assertEqual(manager._path().read_bytes(), original)

    def test_migrate_exact_legacy_preset_keep_custom_and_later_explicit_choice(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, 'prefs.json')
            for targets, expected in [(OLD_DEFAULTS, DEFAULT_TARGETS), (OLD_DEFAULTS[::-1], OLD_DEFAULTS[::-1]),
                                      ([*OLD_DEFAULTS[:2], 'https://custom.example/'], [*OLD_DEFAULTS[:2], 'https://custom.example/'])]:
                path.write_text(json.dumps({'targets': targets, 'extra_proxy': 'http://127.0.0.1:7890', 'interval': 90}))
                manager = Manager(directory)
                self.assertEqual(manager.prefs['targets'], expected)
                self.assertEqual((manager.prefs['extra_proxy'], manager.prefs['interval']), ('http://127.0.0.1:7890', 90))
                manager.close()
            manager = Manager(directory)
            manager.set_prefs({'targets': OLD_DEFAULTS})
            manager.close()
            reopened = Manager(directory)
            self.addCleanup(reopened.close)
            self.assertEqual(reopened.prefs['targets'], OLD_DEFAULTS)
