import json
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.request import Request, urlopen

from netlens import collector, reproduction
from netlens.manager import Manager
from netlens.server import make_server


TASK = dict(app='浏览器', operation='加载网页', target='https://example.org')


def baseline(**kwargs):
    return dict(timestamp='2026-12-01T12:30:00+08:00', facts=[], probes=[], findings=[],
                fingerprint={}, evidence=[])


class ReplayBackend(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.manager = Manager(folder.name, baseline)
        self.addCleanup(self.manager.close)
        self.during = threading.Event()

        def collect(url, phase, references):
            if phase == 'during':
                self.during.set()
            return dict(timestamp='2026-12-01T12:30:05+08:00', phase=phase, probes=[], fingerprint={})

        sampler = patch('netlens.manager.collect_reproduction', side_effect=collect)
        self.sampler = sampler.start()
        self.addCleanup(sampler.stop)
        detector = patch('netlens.manager.detect_local_proxies', return_value={})
        detector.start()
        self.addCleanup(detector.stop)
        self.manager.collect()
        self.manager.worker.join(2)
        self.sampler.assert_not_called()

    @patch('netlens.reproduction.INTERVAL', .03)
    def test_phases_history_retry_and_review(self):
        m = self.manager
        sid = m.session_id
        self.assertIsNone(m.history()['reproduction'])
        review = m.prepare_share()['review_id']
        prefs = m.state()['prefs']
        for i in range(2):
            self.during.clear()
            m.start_reproduction(dict(TASK, change='切换节点' if i else ''))
            self.assertTrue(self.during.wait(2))
            self.assertTrue(m.state()['busy'])
            for func in (m.collect, m.start, lambda: m.start_reproduction(TASK), lambda: m.delete_session(sid)):
                with self.assertRaises(ValueError):
                    func()
            m.finish_reproduction(dict(outcome='success' if i else 'failure', error='' if i else 'HTTP 403'))
            m.worker.join(2)
        case = m.state()['reproduction']
        self.assertEqual(case['status'], 'completed')
        self.assertEqual(case['assessment']['status'], 'confirmed_recovered')
        self.assertEqual(len(case['attempts']), 2)
        for attempt in case['attempts']:
            phases = [s['phase'] for s in attempt['samples']]
            self.assertEqual(phases[0], 'before')
            self.assertIn('during', phases)
            self.assertEqual(phases[-1], 'after')
        self.assertEqual(len(m.history()['samples']), 1)
        self.assertEqual(m.state()['prefs'], prefs)
        with self.assertRaises(ValueError):
            m.export(review_id=review, reviewed=True)
        m.collect(dict(targets=[TASK['target']]), save_prefs=False)
        m.worker.join(2)
        self.assertEqual(m.session_id, sid)
        self.assertEqual(m.history()['reproduction'], case)
        reread = Manager(m.directory).history(sid)
        self.assertEqual(reread['reproduction'], case)
        m.collect()
        m.worker.join(2)
        self.assertIsNone(m.history()['reproduction'])
        self.assertEqual(Manager(m.directory).history(sid)['reproduction_history'], [case])

    @patch('netlens.reproduction.WINDOW', .05)
    def test_timeout_cancel_and_new_case(self):
        m = self.manager
        m.start_reproduction(TASK)
        m.worker.join(2)
        self.assertEqual(m.history()['reproduction']['status'], 'timeout')
        m.start_reproduction(dict(TASK, operation='登录'))
        m.finish_reproduction(dict(outcome='cancelled'))
        m.worker.join(2)
        saved = Manager(m.directory).history(m.session_id)
        self.assertEqual(saved['reproduction']['status'], 'cancelled')
        self.assertEqual(len(saved['reproduction']['attempts']), 1)
        self.assertEqual(saved['reproduction_history'][0]['status'], 'timeout')
        self.assertFalse(m.busy)

    def test_reject_bad_input_and_quick_feedback(self):
        m = self.manager
        for value in [dict(app=''), dict(target='https://example.org/{a,b}'), dict(operation='token=private'), dict(change='密码：private'), dict(symptom='Bearer test'),
                      dict(target='https://name:pass@example.org'), dict(change='cookie: private'),
                      dict(target='https://example.org?a=x'), dict(target=['https://example.org'])]:
            with self.assertRaises(ValueError):
                m.start_reproduction({**TASK, **value})
        with self.assertRaises(ValueError):
            m.finish_reproduction(dict(outcome='success', error='api_key=private'))
        m.finish_reproduction(dict(outcome='occasional'))
        self.assertEqual(m.state()['reproduction']['assessment']['status'], 'occasional')
        self.sampler.assert_not_called()
        self.assertNotIn('private', m._path().read_text())

    def test_in_flight_feedback(self):
        m = self.manager
        for outcome in ('cancelled', 'failure'):
            entered, release = threading.Event(), threading.Event()

            def slow(url, phase, references):
                entered.set()
                release.wait(3)
                return dict(timestamp='2026-12-01T12:30:05+08:00', phase=phase, probes=[], fingerprint={})

            self.sampler.side_effect = slow
            m.start_reproduction(TASK)
            self.assertTrue(entered.wait(2))
            m.finish_reproduction(dict(outcome=outcome))
            with self.assertRaises(ValueError):
                m.start_reproduction(TASK)
            with self.assertRaises(ValueError):
                m.finish_reproduction(dict(outcome='success'))
            release.set()
            m.worker.join(2)
            self.assertFalse(m.busy)
            last = m.history()['reproduction']['attempts'][-1]
            self.assertEqual(last['outcome'], outcome)
            self.assertEqual([s['phase'] for s in last['samples']],
                             [] if outcome == 'cancelled' else ['before', 'after'])

    def test_local_api(self):
        server = make_server(self.manager)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        url, token = server.url.split('#')
        for endpoint, data in [('start', TASK), ('finish', dict(outcome='failure'))]:
            request = Request(url + 'api/reproduction/' + endpoint, json.dumps(data).encode(),
                              {'X-Netlens-Token': token, 'Content-Type': 'application/json'})
            with urlopen(request, timeout=3) as response:
                self.assertTrue(json.load(response)['ok'])
        self.manager.worker.join(2)
        self.assertEqual(self.manager.history()['reproduction']['assessment']['status'], 'failed')

    def test_only_actual_sites_are_reused(self):
        sites = ['https://example.org/', 'https://example.org/a', 'https://ref.example/',
                 'https://another.example/']
        sample = dict(probes=[dict(target=t) for t in sites])
        self.assertEqual(reproduction.reference_sites(sample, TASK['target']), sites[2:3])
        self.assertEqual(reproduction.reference_sites(sample, ''), [sites[0], sites[2]])
        self.assertEqual(reproduction.reference_sites(dict(probes=sample['probes'][:2]), TASK['target']), [])
        self.assertEqual(reproduction.reference_sites(dict(probes=[]), ''), [])

    def test_lightweight_commands(self):
        def command(item, timeout):
            return dict(id=item[0], output='HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 7890'
                        if item[0] == 'proxy' else '', status='ok')
        with patch.object(collector, 'run_command', side_effect=command) as commands, \
             patch.object(collector, 'probe', side_effect=lambda url, address, route: (dict(target=url), {})):
            result = collector.collect_reproduction(TASK['target'], 'before', ['https://ref.example/'])
            self.assertEqual({c.args[0][0] for c in commands.call_args_list}, {'proxy', 'dns', 'route4', 'route6'})
            self.assertEqual([p['role'] for p in result['probes']], ['target', 'target', 'reference'])
            self.assertTrue(result['probes'][0]['system_proxy_for_target'])
            self.assertFalse(result['probes'][1]['system_proxy_for_target'])
            self.assertEqual(result['probes'][0]['target'], result['probes'][1]['target'])
            refs = collector.collect_reproduction('', 'during', ['https://a.example/', 'https://b.example/'])
            self.assertEqual([p['role'] for p in refs['probes']], ['reference', 'reference'])
            result = collector.collect_reproduction(TASK['target'], 'after')
            self.assertEqual({p['target'] for p in result['probes']}, {TASK['target']})
            self.assertEqual(collector.collect_reproduction('', 'during')['probes'], [])
