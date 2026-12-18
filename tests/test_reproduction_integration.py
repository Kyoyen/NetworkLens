"""Run the loopback API and real collectors against synthetic command output."""
import json
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.request import ProxyHandler, Request, build_opener

from netlens.manager import Manager
from netlens.server import make_server


SERVICE = 'https://service.private.example/privatepath'
REF = 'https://ref.private.example/'
TASK = dict(app='私有应用', operation='上传私有文件', target=SERVICE, symptom='转圈')


class ReproductionIntegration(unittest.TestCase):
    def setUp(self):
        self.urls = []
        self.during = threading.Event()
        self.checked = threading.Event()
        for mock in (patch('netlens.collector.run_command', side_effect=self.command),
                     patch('netlens.proxy_runtime.collect_proxy_runtime', return_value={'clients': []}),
                     patch('netlens.manager.detect_local_proxies', return_value={}),
                     patch('netlens.reproduction.INTERVAL', .05)):
            mock.start()
            self.addCleanup(mock.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.manager = Manager(folder.name)
        self.addCleanup(self.manager.close)
        server = make_server(self.manager)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, args=(.02,), daemon=True).start()
        self.addCleanup(server.shutdown)
        self.url, self.token = server.url.split('#')
        self.client = build_opener(ProxyHandler({}))

    def command(self, item, **kwargs):
        name, label, args = item
        output, rc = '', 0
        if name == 'proxy':
            output = 'HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 7890'
        if name.startswith('probe_'):
            self.urls.append(args[-1])
            if args[args.index('--proxy') + 1]:
                output = '200\t0.2\t0.01\t0.02\t0.03\t127.0.0.1\t0.1'
                if self.urls.count(SERVICE) >= 3:
                    self.during.set()
            else:
                rc = 28
            self.checked.set()
        return dict(id=name, label=label, command=args[0], status='error' if rc else 'ok',
                    output=output, error='', duration_ms=1, returncode=rc)

    def api(self, endpoint, data=None):
        request = Request(self.url + 'api/' + endpoint, None if data is None else json.dumps(data).encode(),
                          {'X-Netlens-Token': self.token, 'Content-Type': 'application/json'})
        with self.client.open(request, timeout=3) as response:
            if endpoint.startswith('export?'):
                return response.read().decode()
            return json.load(response)

    def join(self):
        self.manager.worker.join(3)
        self.assertFalse(self.manager.busy)
        self.assertFalse(self.manager.error)

    def test_two_attempts_and_export(self):
        self.api('collect', dict(targets=[REF]))
        self.join()
        for outcome in ('failure', 'success'):
            self.urls.clear()
            self.during.clear()
            self.api('reproduction/start', dict(TASK, change='切到私有节点' if outcome == 'success' else ''))
            self.assertTrue(self.during.wait(2))
            self.api('reproduction/finish', dict(outcome=outcome, error='HTTP 403 私有错误' if outcome == 'failure' else ''))
            self.join()
            self.assertEqual(set(self.urls), {SERVICE, REF})
            case = self.api('state')['reproduction']
            self.assertEqual(case['assessment']['status'], 'failed' if outcome == 'failure' else 'confirmed_recovered')
            self.assertNotIn('探测出现失败', case['assessment']['explanation'])
            self.assertIn('服务网址探测成功', case['assessment']['explanation'])
        self.assertEqual(len(case['attempts']), 2)
        preview = self.api('share-preview', {})
        ai = self.api('export?format=ai&reviewed=1&review=' + preview['review_id'])
        self.assertEqual(ai, preview['ai_chat_text'])
        for phrase in ('第 1 次', '第 2 次', '仍失败', '操作前', '操作中', '操作后', '服务对照', '系统代理', 'curl 28', 'HTTP 200', '403'):
            self.assertIn(phrase, ai)
        for secret in ('私有', 'private.example', 'privatepath'):
            self.assertNotIn(secret, json.dumps(preview, ensure_ascii=False))

    def test_quick_feedback_then_reference_only_and_monitor(self):
        self.api('collect', dict(targets=[REF]))
        self.join()
        self.api('reproduction/finish', dict(outcome='success'))
        self.assertFalse(self.api('state')['reproduction']['attempts'][0]['samples'])
        self.checked.clear()
        self.api('reproduction/start', dict(TASK, target=''))
        self.assertTrue(self.checked.wait(2))
        self.api('reproduction/finish', dict(outcome='failure'))
        self.join()
        self.assertEqual(set(self.urls), {REF})
        old = self.api('session')
        self.assertIn('没有对应服务网址', old['reproduction']['assessment']['explanation'])
        self.assertEqual(old['reproduction_history'][0]['assessment']['status'], 'confirmed_recovered')
        self.checked.clear()
        self.api('start', {})
        self.assertTrue(self.checked.wait(2))
        self.api('stop', {})
        self.manager.monitor_thread.join(2)
        self.join()
        self.assertIsNone(self.api('session')['reproduction'])
        self.assertEqual(self.api('session?id=' + old['session_id'])['reproduction'], old['reproduction'])
