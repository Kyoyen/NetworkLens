import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from netlens.manager import Manager
from netlens.report import Redactor, export_report


def sample(**_):
    return dict(timestamp='2026-11-16T12:00:00+08:00',summary=dict(title='测试',level='ok',detail='说明'),facts=[],probes=[],findings=[],evidence=[],fingerprint={'状态':'A'})


class ManagerTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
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
