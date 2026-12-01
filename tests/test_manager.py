import json
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from netlens.manager import Manager
from netlens.report import Redactor, export_report


def sample(**_):
    return dict(timestamp='2026-11-16T12:00:00+08:00',summary=dict(title='测试',level='ok',detail='说明'),facts=[],probes=[],findings=[],evidence=[],fingerprint={'状态':'A'})


class ManagerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        detector = patch('netlens.manager.detect_local_proxies', return_value=dict(system=[], listeners=[], system_status='ok'))
        self.detector = detector.start()
        self.addCleanup(detector.stop)
        self.m = Manager(self.temp.name, sample)
    def tearDown(self):
        self.m.close(); self.temp.cleanup()
    def test_persist_and_export(self):
        self.m.collect(); self.m.worker.join(2)
        self.m.note('切换节点')
        sid=self.m.session_id
        self.assertEqual(len(self.m.history()['samples']),1)
        self.assertTrue(self.m.export().is_file())
        self.m._new_session()
        recovered=self.m.history(sid)
        self.assertEqual(len(recovered['samples']),1)
        self.assertEqual(recovered['events'][-1]['detail'],'切换节点')
    def test_truncated_line_recovery(self):
        self.m.collect(); self.m.worker.join(2)
        sid=self.m.session_id
        with self.m._path().open('a') as f: f.write('{bad')
        self.m._new_session()
        data=self.m.history(sid)
        self.assertEqual(len(data['samples']),1)
        self.assertEqual(len(data['warnings']),1)

    def test_proxy_detection_cached_between_polls_and_refreshed_after_expiry(self):
        with patch('netlens.manager.time.monotonic', return_value=100) as clock:
            self.detector.return_value['listeners'] = ['http://127.0.0.1:7897']
            self.m.state()['detected_proxies']['listeners'].clear()
            clock.return_value = 103
            self.assertEqual(self.m.state()['detected_proxies']['listeners'], ['http://127.0.0.1:7897'])
            self.detector.assert_called_once()
            clock.return_value = 104
            self.detector.return_value = dict(system=['http://127.0.0.1:6152'], listeners=[], system_status='ok')
            self.assertEqual(self.m.state()['detected_proxies'], self.detector.return_value)
            self.assertEqual(self.detector.call_count, 2)

    def test_preferences_accept_six_targets_and_preserve_saved_three(self):
        targets = [f'https://site{i}.example/' for i in range(6)]
        for size in (3, 6):
            with self.subTest(size=size):
                self.m.set_prefs({'targets': targets[:size]})
                reloaded = Manager(self.temp.name, sample)
                self.assertEqual(reloaded.state()['prefs']['targets'], targets[:size])
        with self.assertRaises(ValueError):
            self.m.set_prefs({'targets': targets + ['https://another.example/']})

    def test_session_diagnosis_uses_rounds_and_notes_outside_state_window(self):
        first = sample()
        first['probes'] = [dict(target='https://example.test/', route='no_explicit_proxy',
                                http_code=0, returncode=7, status='error')]
        later = sample()
        later['probes'] = [{**first['probes'][0], 'http_code': 200, 'returncode': 0, 'status': 'ok'}]
        self.m.samples = [first] + [later] * 300
        self.m.events = [dict(timestamp=first['timestamp'], title='人工标记', detail='断连')] + [
            dict(timestamp=later['timestamp'], title='状态变化')] * 1000

        state = self.m.state()
        assessment = state['session_assessment']
        self.assertEqual(assessment['sample_count'], 301)
        self.assertEqual(assessment['pattern'], 'recovered')
        self.assertEqual(len(assessment['notes']), 1)
        self.assertEqual(len(state['samples']), 300)
        self.assertEqual(len(state['events']), 1000)

    def test_selected_history_recalculates_remedies_without_rewriting_record(self):
        result = sample()
        result['probes'] = [dict(target='https://example.test/', route='no_explicit_proxy',
                                 http_code=0, returncode=60, status='error')]
        self.m.collector = lambda **kwargs: result
        for _ in range(3):
            self.m.collect()
            self.m.worker.join(2)
        original = self.m._path().read_bytes()
        session_id = self.m.session_id
        current = self.m.state()
        self.m._new_session()
        historical = self.m.history(session_id)

        self.assertEqual(current['session_assessment'], historical['session_assessment'])
        self.assertEqual(historical['session_assessment']['pattern'], 'persistent_fail')
        self.assertEqual(self.m.state()['session_assessment']['sample_count'], 0)
        self.assertTrue(any('sntp' in cmd['cmd'] for remedy in historical['samples'][-1]['remedies']
                            for cmd in remedy['commands']))
        self.assertEqual(original, self.m._path(session_id).read_bytes())
        self.assertNotIn('remedies', result)
    def test_bad_input_does_not_launch(self):
        with self.assertRaises(ValueError): self.m.start({'interval':1})
        with self.assertRaises(ValueError): self.m.collect({'targets':['https://x.test/?token=secret']})
        with self.assertRaises(ValueError): self.m.history('../../test')
        self.assertFalse(self.m.busy)
    def test_change_events_and_failure_survive(self):
        self.m.collect(); self.m.worker.join(2)
        def other(**kw):
            s=sample(); s['fingerprint']={'状态':'B'}; return s
        self.m.collector=other
        self.m.collect(); self.m.worker.join(2)
        self.assertIn('A → B',self.m.events[-1]['detail'])
        def fail(**kw): raise OSError('disk full')
        self.m.collector=fail
        self.m.collect(); self.m.worker.join(2)
        self.assertIn('disk full',self.m.error)
        self.assertEqual(len(self.m.samples),2)
    def test_save_failure_is_visible(self):
        from unittest.mock import patch
        with patch.object(self.m, '_append', side_effect=OSError('No space left')):
            self.m.collect(); self.m.worker.join(2)
        self.assertFalse(self.m.busy)
        self.assertIn('No space left', self.m.error)
        self.assertEqual(self.m.samples, [])

    def test_stop_keeps_records(self):
        self.m.start({'interval':15,'duration':60})
        import time; time.sleep(.1)
        self.m.stop()
        if self.m.worker: self.m.worker.join(2)
        self.assertFalse(self.m.monitoring)
        self.assertEqual(len(self.m.samples),1)

    def test_history_list_has_searchable_metadata_and_legacy_explanations(self):
        def legacy(**kw):
            result = sample()
            result['probes'] = [{'target':'https://example.test/','route':'no_explicit_proxy','http_code':200,'status':'ok','returncode':0}]
            return result
        self.m.collector = legacy
        self.m.collect(); self.m.worker.join(2)
        sid = self.m.session_id
        raw = self.m._path().read_text()
        self.m._event('开始观察', '观察开始')
        info = self.m.sessions()[0]
        self.assertEqual(info['kind'], 'observation')
        self.assertEqual(info['targets'], ['https://example.test/'])
        self.assertEqual(info['count'], 1)
        self.assertTrue(info['ended'])
        self.assertIn('title', info['summary'])
        self.m._new_session()
        shown = self.m.history(sid)['samples'][0]
        self.assertIn('assessment', shown)
        self.assertIn('issues', shown['assessment'])
        self.assertNotIn('assessment', raw)
        self.assertNotIn('assessment', self.m._path(sid).read_text())


    def test_history_refreshes_explanations_without_overwriting_evidence(self):
        from netlens.manager import present_sample
        original = sample()
        original['probes'] = [dict(target='https://example.test/', route='no_explicit_proxy', http_code=200, returncode=28, status='warn')]
        original['assessment'] = {'title': '旧说明'}
        shown = present_sample(original)
        self.assertEqual(shown['assessment']['issues'][0]['id'], 'body_timeout')
        self.assertNotEqual(shown['assessment']['title'], '旧说明')
        self.assertEqual(original['assessment'], {'title': '旧说明'})


    def test_history_search_preserves_past_errors_and_notes_after_recovery(self):
        from tests.test_diagnosis import sample as probe_sample
        def failure(**kwargs):
            result = sample()
            result.update(probe_sample(28, 200, 'warn'))
            return result
        self.m.collector = failure
        self.m.collect(); self.m.worker.join(2)
        self.m.note('视频会议中断，切换手机热点')
        def recovery(**kwargs):
            result = sample(); result.update(probe_sample()); return result
        self.m.collector = recovery
        self.m.collect(); self.m.worker.join(2)
        meta = self.m.sessions()[0]
        self.assertEqual(meta['summary']['level'], 'ok')
        self.assertEqual(meta['attention_count'], 1)
        self.assertIn('curl 28', meta['search_text'])
        self.assertIn('手机热点', meta['search_text'])

    def test_network_changes_have_readable_results(self):
        from netlens.manager import describe_change
        key = 'https://example.com/|no_explicit_proxy'
        text = describe_change('探测状态', {key: '200:ok:0'}, {key: '0:error:28'})
        self.assertIn('example.com', text)
        self.assertIn('HTTP 200', text)
        self.assertIn('请求超时', text)
        self.assertNotIn('no_explicit_proxy', text)
        self.assertNotIn('0:error', text)
        text = describe_change('接口连接状态', {'en0': ['status: active']}, {'en0': ['status: inactive']})
        self.assertIn('接口未启用', text)

    def test_reviewed_export_uses_the_preview_snapshot(self):
        self.m.collect(); self.m.worker.join(2)
        preview = self.m.prepare_share()
        self.m.collect(); self.m.worker.join(2)
        self.m.note('预览之后才写下的私人备注')
        with self.assertRaisesRegex(ValueError, '核对'):
            self.m.export(review_id=preview['review_id'])
        path = self.m.export(review_id=preview['review_id'], reviewed=True)
        with zipfile.ZipFile(path) as z:
            evidence = json.loads(z.read('evidence.json'))
            self.assertEqual(len(evidence['samples']), 1)
            self.assertEqual(z.read('问题描述.txt').decode(), preview['question_text'])
            self.assertEqual(z.read('搜索关键词.txt').decode(), preview['search_text'])
            self.assertNotIn('私人备注', z.read('evidence.json').decode())
        self.assertEqual(len(self.m.samples), 2)

    def test_sharing_requires_samples_valid_choices_and_current_review(self):
        with self.assertRaises(ValueError): self.m.prepare_share()
        self.m.collect(); self.m.worker.join(2)
        for options in ([], False, {'include_raw':'false'}, {'unknown':True}):
            with self.assertRaises(ValueError): self.m.prepare_share(options=options)
        with self.assertRaises(ValueError): self.m.export(options={'include_raw':True})
        preview = self.m.prepare_share(options={'include_raw':True})
        with self.assertRaises(ValueError):
            self.m.export(session_id='20261116-010101-aaaaaaaa', review_id=preview['review_id'], reviewed=True)
        self.m._share_reviews[preview['review_id']]['created'] -= 901
        with self.assertRaisesRegex(ValueError, '过期'):
            self.m.export(review_id=preview['review_id'], reviewed=True)

    def test_manual_proxy_replays_latest_value_without_changing_samples(self):
        self.m.collect()
        self.m.worker.join(2)
        self.m.set_manual_proxy({'software': ' Stash ', 'mode': 'rule', 'node': '大阪', 'rule': 'DomainSuffix,example.net'})
        first = self.m.state()['manual_proxy']
        self.assertEqual(first['software'], 'Stash')
        self.assertNotIn('manual_proxy', self.m.samples[0])
        self.m.set_manual_proxy({**first, 'node': '东京'})
        sid = self.m.session_id
        rows = [json.loads(line) for line in self.m._path().read_text().splitlines()]
        self.assertEqual([row['kind'] for row in rows], ['sample', 'manual_proxy', 'manual_proxy'])
        restarted = Manager(self.temp.name, sample)
        self.assertEqual(restarted.history(sid)['manual_proxy'], {**first, 'node': '东京'})
        self.assertEqual(restarted.state()['manual_proxy'], {})
        self.m.set_manual_proxy({})
        self.assertEqual(restarted.history(sid)['manual_proxy'], {})

    def test_manual_proxy_save_and_clear_invalidate_only_current_session_reviews(self):
        self.m.collect(); self.m.worker.join(2)
        historical_session = self.m.session_id
        historical_review = self.m.prepare_share()['review_id']
        self.m._new_session()
        self.m.collect(); self.m.worker.join(2)

        for manual in ({'node': 'Tokyo node'}, {}):
            with self.subTest(manual=manual):
                reviews = [self.m.prepare_share()['review_id'] for _ in range(2)]
                self.m.set_manual_proxy(manual)
                for review_id in reviews:
                    with self.assertRaisesRegex(ValueError, '预览已过期'):
                        self.m.export(review_id=review_id, reviewed=True)
                self.assertEqual(self.m.prepare_share().get('manual_proxy', {}).get('node'),
                                 '[节点-1]' if manual else None)
        self.assertTrue(self.m.export(historical_session, review_id=historical_review, reviewed=True).is_file())

    def test_manual_proxy_validation_rejects_credentials_before_writing(self):
        values = ['vmess://abc', 'vless://abc', 'SS://abc', 'ssr://abc', 'trojan://abc',
                  'hysteriav2://abc', 'token=abc', 'secret = abc', 'password=abc', 'Bearer abc',
                  'https://proxy.example/subscribe', 'https://user:pass@proxy.example/',
                  'https://proxy.example/?%74oken=abc', 'eyJxyz.header.signature',
                  '0123456789abcdef0123456789abcdef0123456789abcdef']
        for value in values:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, '凭据、密钥或订阅链接'):
                self.m.set_manual_proxy({'rule': value})
        for data in ({'mode': 'auto'}, {'node': 123}, {'node': '节点' * 61}, {'rule': 'a\nb'}, {'unknown': ''}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.m.set_manual_proxy(data)
        self.assertFalse(self.m._path().exists())
        self.assertEqual(self.m.state()['manual_proxy'], {})

    def test_prefs_are_saved_on_collect_reloaded_and_validated_before_write(self):
        self.m.collect({'targets': ['https://example.test'], 'interval': 45, 'include_logs': True})
        self.m.worker.join(2)
        self.m.set_prefs({'extra_proxy': 'socks5h://127.0.0.1:7891', 'duration': 120})
        prefs_path = Path(self.temp.name) / 'prefs.json'
        saved = json.loads(prefs_path.read_text())
        self.assertEqual(saved, dict(targets=['https://example.test/'], extra_proxy='socks5h://127.0.0.1:7891',
                                     interval=45, duration=120, include_logs=True))
        self.assertEqual(stat.S_IMODE(prefs_path.stat().st_mode), 0o600)
        self.assertEqual(Manager(self.temp.name, sample).state()['prefs'], saved)
        for changes in ({'secret': 'demo'}, {'targets': ['https://example.test/%74oken=abc']},
                        {'extra_proxy': 'http://user:password@127.0.0.1:9000'},
                        {'duration': 0}, {'include_logs': 'false'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.m.set_prefs(changes)
        self.assertEqual(json.loads(prefs_path.read_text()), saved)

    def test_explicit_prefs_save_restores_values_after_another_instance_writes(self):
        self.m.set_prefs({'interval': 45})
        other = Manager(self.temp.name, sample)
        other.set_prefs({'interval': 90})
        self.assertEqual(self.m.state()['prefs']['interval'], 45)

        self.m.set_prefs({'interval': 45})

        self.assertEqual(Manager(self.temp.name, sample).state()['prefs']['interval'], 45)

    def test_collect_without_saving_uses_temporary_options_and_preserves_prefs(self):
        calls = []
        self.m.collector = lambda **opts: calls.append(opts) or sample()
        target = 'https://single.test/'
        self.m.collect({'targets': [target]}, save_prefs=False)
        self.m.worker.join(2)
        path = Path(self.temp.name) / 'prefs.json'
        self.assertFalse(path.exists())

        self.m.set_prefs({'targets': ['https://first.test/', 'https://second.test/']})
        before = path.read_bytes()
        options = dict(targets=[target], extra_proxy='http://127.0.0.1:7890', include_logs=True)
        self.m.collect(options, save_prefs=False)
        self.m.worker.join(2)
        self.assertEqual(calls[-1], options)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(self.m.state()['prefs'], json.loads(before))

    def test_collect_accepts_long_document_path_but_rejects_url_credentials(self):
        calls = []
        self.m.collector = lambda **opts: calls.append(opts) or sample()
        url = 'https://example.com/documentation-for-network-administrators/'
        self.m.collect({'targets': [url]})
        self.m.worker.join(2)
        self.assertEqual(calls[0]['targets'], [url])
        self.assertEqual(Manager(self.temp.name).state()['prefs']['targets'], [url])
        for path in ('v2/%73ubscribe', 'token%3Dprivate', 'guide?token=abc', 'sk-abcdefghijklmnop'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.m.collect({'targets': ['https://example.com/' + path]})
        self.assertEqual(len(calls), 1)

    def test_sample_now_keeps_observation_and_uses_its_original_settings(self):
        entered = threading.Event()
        release = threading.Event()
        calls = []
        def blocking_sample(**kwargs):
            calls.append(kwargs)
            entered.set()
            release.wait(2)
            return sample()

        with self.assertRaisesRegex(ValueError, '持续观察'):
            self.m.sample_now()
        self.m.collector = blocking_sample
        self.m.start({'targets': ['https://first.test'], 'interval': 15, 'duration': 60})
        self.assertEqual(json.loads((Path(self.temp.name) / 'prefs.json').read_text())['interval'], 15)
        self.assertTrue(entered.wait(2))
        event, deadline = self.m.stop_event, self.m.deadline
        try:
            with self.assertRaisesRegex(ValueError, '正在采集'):
                self.m.sample_now()
        finally:
            release.set()
        self.m.worker.join(2)
        self.m.set_prefs({'targets': ['https://second.test']})
        self.m.sample_now()
        self.m.worker.join(2)
        self.assertEqual([call['targets'] for call in calls], [['https://first.test/']] * 2)
        self.assertEqual(len(self.m.history()['samples']), 2)
        self.assertTrue(self.m.monitoring)
        self.assertIs(self.m.stop_event, event)
        self.assertFalse(event.is_set())
        self.assertEqual(self.m.deadline, deadline)

    def test_delete_session_handles_active_current_empty_current_and_history(self):
        empty = self.m.session_id
        self.m.delete_session(empty)
        self.assertNotEqual(self.m.session_id, empty)
        self.m.collect()
        self.m.worker.join(2)
        old = self.m.session_id
        review = self.m.prepare_share()['review_id']
        self.assertEqual(self.m.state()['sessions'][0]['id'], old)
        self.m.start({'interval': 15, 'duration': 60})
        current = self.m.session_id
        with self.assertRaisesRegex(ValueError, '当前'):
            self.m.delete_session(current)
        for bad in ('../outside', '', None, 1, '２０２６1116-120000-abcdefab'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.m.delete_session(bad)
        self.m.delete_session(old)
        self.assertFalse(self.m._path(old).exists())
        self.assertNotIn(old, self.m._session_meta)
        with self.assertRaisesRegex(ValueError, '过期'):
            self.m.export(review_id=review, reviewed=True)
        self.m.close()
        self.m.delete_session(current)
        self.assertFalse(self.m._path(current).exists())
        self.assertNotEqual(self.m.session_id, current)
        self.assertEqual(self.m.state()['samples'], [])

    def test_delete_rejects_current_during_single_check(self):
        release = threading.Event()
        def blocking_sample(**kwargs):
            release.wait(2)
            return sample()
        self.m.collector = blocking_sample
        self.m.collect()
        try:
            with self.assertRaisesRegex(ValueError, '当前检查'):
                self.m.delete_session(self.m.session_id)
        finally:
            release.set()

    def test_other_process_cannot_delete_record_during_single_check(self):
        entered, release = threading.Event(), threading.Event()

        def collect(**opts):
            entered.set()
            release.wait(10)
            return sample(**opts)

        self.m.collector = collect
        self.m.note('检查之前')
        sid = self.m.session_id
        self.m.collect()
        try:
            self.assertTrue(entered.wait(2))
            delete = """
import sys
from netlens.manager import Manager

try:
    Manager(sys.argv[1]).delete_session(sys.argv[2])
except ValueError as exc:
    print(str(exc))
else:
    sys.exit("unexpected deletion")
"""
            result = subprocess.run([sys.executable, '-B', '-c', delete, self.temp.name, sid],
                                    capture_output=True, text=True, timeout=5, check=True)
            self.assertIn('另一实例正在检查或持续观察', result.stdout)
            self.assertTrue(self.m._path(sid).exists())
        finally:
            release.set()
            self.m.worker.join(2)
        other = Manager(self.temp.name, sample)
        self.assertEqual(len(other.history(sid)['samples']), 1)
        self.assertFalse(self.m._path(sid).with_suffix('.lock').exists())
        other.delete_session(sid)
        self.assertFalse(self.m._path(sid).exists())

    def test_observation_lock_survives_idle_period_and_final_sample_after_stop(self):
        first_done = threading.Event()
        final_entered, release_final = threading.Event(), threading.Event()

        def collect(**opts):
            if first_done.is_set():
                final_entered.set()
                release_final.wait(5)
            first_done.set()
            return sample(**opts)

        self.m.collector = collect
        other = Manager(self.temp.name, sample)
        self.m.start()
        sid = self.m.session_id
        try:
            self.assertTrue(first_done.wait(2))
            self.m.worker.join(2)
            self.assertFalse(self.m.busy)
            with self.assertRaisesRegex(ValueError, '另一实例'):
                other.delete_session(sid)
            self.m.sample_now()
            self.assertTrue(final_entered.wait(2))
            self.m.stop()
            self.assertFalse(self.m.monitoring)
            with self.assertRaisesRegex(ValueError, '另一实例'):
                other.delete_session(sid)
        finally:
            release_final.set()
            self.m.close()
        self.assertEqual(len(other.history(sid)['samples']), 2)
        self.assertFalse(self.m._path(sid).with_suffix('.lock').exists())
        other.delete_session(sid)
        self.assertFalse(self.m._path(sid).exists())

    def test_cross_instance_delete_switches_session_and_blocks_stale_preview_export(self):
        self.m.collect({'targets': ['https://example.test/']})
        self.m.worker.join(2)
        old_sid = self.m.session_id
        preview = self.m.prepare_share(old_sid)
        other = Manager(self.temp.name, sample)
        other.delete_session(old_sid)
        with self.assertRaisesRegex(ValueError, '已被删除'):
            self.m.export(old_sid, 'zip', review_id=preview['review_id'], reviewed=True)
        self.m.collect({'targets': ['https://example.test/']})
        self.m.worker.join(2)
        self.assertNotEqual(self.m.session_id, old_sid)
        self.assertFalse(self.m._path(old_sid).exists())
        self.assertEqual(len(self.m.state()['samples']), 1)

    def test_manual_writes_switch_session_after_cross_instance_deletion(self):
        other = Manager(self.temp.name, sample)
        manual = {'node': '东京'}
        for seed in ('samples', 'events', 'cleared_manual_only'):
            for kind, write in (
                ('event', lambda: self.m.note('新备注')),
                ('manual_proxy', lambda: self.m.set_manual_proxy(manual)),
            ):
                with self.subTest(seed=seed, kind=kind):
                    self.m._new_session()
                    if seed == 'samples':
                        self.m.collect()
                        self.m.worker.join(2)
                    elif seed == 'events':
                        self.m.note('旧备注')
                    else:
                        self.m.set_manual_proxy(manual)
                        self.m.set_manual_proxy({})
                    old_sid = self.m.session_id
                    other.delete_session(old_sid)
                    write()
                    new_sid = self.m.session_id
                    self.assertNotEqual(new_sid, old_sid)
                    self.assertFalse(self.m._path(old_sid).exists())
                    self.assertFalse(self.m._path(old_sid).with_suffix('.lock').exists())
                    self.assertFalse(self.m._path(new_sid).with_suffix('.lock').exists())
                    row = json.loads(self.m._path(new_sid).read_text())
                    self.assertEqual(row['kind'], kind)
                    saved = other.history(new_sid)
                    self.assertEqual(saved['samples'], [])
                    if kind == 'event':
                        self.assertEqual([e['detail'] for e in saved['events']], ['新备注'])
                    else:
                        self.assertEqual(saved['manual_proxy']['node'], '东京')

    def test_manual_writes_hold_the_session_lock_through_append(self):
        self.m.note('已有记录')
        sid = self.m.session_id
        other = Manager(self.temp.name, sample)
        append = self.m._append

        def assert_locked(kind, data):
            with self.assertRaisesRegex(ValueError, '另一实例'):
                other.delete_session(sid)
            append(kind, data)

        with patch.object(self.m, '_append', side_effect=assert_locked) as guarded:
            self.m.note('检查锁')
            self.m.set_manual_proxy({'node': '东京'})
        self.assertEqual(guarded.call_count, 2)
        self.assertEqual(self.m.session_id, sid)
        other.delete_session(sid)
        self.assertFalse(self.m._path(sid).exists())


class RedactionTest(unittest.TestCase):
    def test_credentials_and_identifiers(self):
        r=Redactor()
        s='https://alice:pass@example.com/p?token=abc 192.168.2.3 192.168.2.3 2001:4860:4860::8888 aa:bb:cc:dd:ee:ff x@company.com /Users/alice/Desktop key\nAuthorization: Bearer PRIVATE'
        c=r.text(s)
        for private in ['alice','pass','token=abc','192.168.2.3','2001:4860:4860::8888','aa:bb:cc:dd:ee:ff','x@company.com','PRIVATE']:
            self.assertNotIn(private,c)
        self.assertEqual(c.count('[局域网IP-1]'),2)
    def test_structured_credentials(self):
        clean = Redactor().clean({'token':'SECRET_VALUE','nested':{'password':'SECRET_VALUE'}})
        self.assertNotIn('SECRET_VALUE', json.dumps(clean))

    def test_html_escapes_untrusted_evidence(self):
        data={'samples':[sample()], 'events':[{'timestamp':'now','title':'<script>alert(1)</script>','detail':'hello'}]}
        with tempfile.TemporaryDirectory() as d:
            p=export_report(data,d,'html', {'include_notes': True, 'include_raw': True})
            self.assertNotIn('<script>',p.read_text())
            self.assertIn('&lt;script&gt;',p.read_text())

if __name__=='__main__': unittest.main()
