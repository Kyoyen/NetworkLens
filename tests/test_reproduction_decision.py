import json
import unittest
from netlens.diagnosis import assess_reproduction, assess_session
from netlens.report import _prepare_share

A = 'https://service.private.example/secretpath'
B = 'https://reference.private.example/'
NOW = '2026-12-01T10:01:00+08:00'


def probe(target=A, http=200, port=None, source='system'):
    p = dict(target=target, route='no_explicit_proxy', http_code=http, returncode=0 if http else 28)
    if port:
        p.update(proxy_source=source, proxy_address=f'127.0.0.1:{port}',
                 route='explicit_proxy', system_proxy_for_target=source == 'system')
    return p


def sample(*probes, phase='during'):
    return dict(timestamp=NOW, phase=phase, probes=list(probes), fingerprint={})


def case(outcome='pending', error=''):
    return dict(app='私密应用', operation='上传私密文档', symptom='转圈', target=A,
                attempts=[dict(started=NOW, outcome=outcome, change='切到热点', error=error, samples=[
                    sample(probe(http=0), probe(B), phase='before'),
                    sample(probe(http=0), probe(B)), sample(probe(), probe(B), phase='after')])])


class RecoveryTests(unittest.TestCase):
    def test_same_paths_required(self):
        for first, last in [
            ([probe(http=0)], [probe(B)]),
            ([probe(http=0), probe(B, 0)], [probe()]),
            ([probe(A, 0, 7890)], [probe(A, 200, 7891)]),
            ([probe(A, 0, 7890)], [probe(A, 200, 7890, 'manual')]),
            *[([probe(http=0)], [probe(http=code)]) for code in (302, 401, 403, 407, 429)]
        ]:
            with self.subTest(last=last):
                self.assertNotEqual(assess_session([sample(*first), sample(*last), sample(*last)], [])['pattern'], 'recovered')

    def test_user_feedback_precedes_probes(self):
        for outcome, expected in [('success', 'confirmed_recovered'), ('pending', 'probe_recovered'),
                                  ('failure', 'failed'), ('occasional', 'occasional'),
                                  ('timeout', 'unverified'), ('cancelled', 'unverified')]:
            self.assertEqual(assess_reproduction(case(outcome))['status'], expected)
        self.assertIn('暂停重试', assess_reproduction(case('failure', 'HTTP 429'))['next_step'])

    def test_reference_does_not_establish_recovery(self):
        c = case()
        c['attempts'][0]['samples'][-1] = sample(probe(B), phase='after')
        self.assertEqual(assess_reproduction(c)['status'], 'unverified')
        c['target'] = ''
        self.assertEqual(assess_reproduction(c)['status'], 'unverified')

    def test_missing_proxy_endpoint_and_late_rate_limit(self):
        rows = [sample(dict(probe(http=http), route='explicit_proxy')) for http in (0, 200, 200)]
        self.assertNotEqual(assess_session(rows, [])['pattern'], 'recovered')
        c = case('failure')
        c['attempts'][0]['samples'][-1] = sample(probe(http=429), phase='after')
        result = assess_reproduction(c)
        self.assertIn('暂停重试', result['next_step'])
        self.assertIn('429', result['explanation'])

    def test_multiple_attempts(self):
        c = case('failure')
        c['attempts'].append(dict(outcome='pending', samples=[sample(probe(), phase='after')]))
        self.assertEqual(assess_reproduction(c)['status'], 'probe_recovered')
        for field, other in [('operation', '其他操作'), ('app', '其他应用'), ('target', B)]:
            with self.subTest(field=field):
                c['attempts'][0][field] = other
                self.assertEqual(assess_reproduction(c)['status'], 'unverified')
                del c['attempts'][0][field]

    def test_share_redacts_private_fields_and_keeps_evidence(self):
        c = case('failure', 'HTTP 429 Bearer PRIVATE_TOKEN 192.168.1.4')
        c['assessment'] = {'title': '私密应用'}
        data = dict(samples=[sample(probe())], reproduction=c, reproduction_history=[c] * 30)
        clean, preview, _ = _prepare_share(data)
        text = json.dumps([clean, preview], ensure_ascii=False)
        for value in ('私密应用', '私密文档', '切到热点', 'PRIVATE_TOKEN', '192.168.1.4', 'private.example', 'secretpath'):
            self.assertNotIn(value, text)
        for value in ('上传', '转圈', '仍失败', '操作前', '操作中', '操作后', 'curl 28', 'HTTP 200', '参照', '暂停重试'):
            self.assertIn(value, preview['ai_chat_text'])
        self.assertLessEqual(len(preview['ai_chat_text']), 15000)
        data['reproduction'] = None
        _, preview, _ = _prepare_share(data, dict(include_domains=True, include_notes=True))
        for value in ('历史复现', '切到热点', '私密应用', 'service.private.example'):
            self.assertIn(value, preview['ai_chat_text'])
        for value in ('当前复现', 'PRIVATE_TOKEN', 'secretpath'):
            self.assertNotIn(value, preview['preview_text'])

    def test_credentials_in_opted_in_notes(self):
        from netlens.reproduction import validate
        for value in ('失败Bearer PRIVATE_VAL', 'passwd：hello123', 'Authorization：Basic YWJjOjEyMw==',
                      '授权 Basic YWJjOjEyMw=='):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate(dict(app='应用', operation=value))
                c = case()
                c['attempts'][0]['change'] = value
                clean, preview, _ = _prepare_share(dict(samples=[], reproduction=c), dict(include_notes=True))
                self.assertNotIn(value.split()[-1].split('：')[-1], json.dumps([clean, preview], ensure_ascii=False))

    def test_no_reference_site_in_shared_assessment(self):
        c = case('failure')
        c['references'] = []
        c['attempts'][0]['samples'] = [sample(probe())]
        clean, preview, _ = _prepare_share(dict(samples=[], reproduction=c))
        for text in (clean['reproduction']['assessment']['explanation'], preview['ai_chat_text']):
            self.assertIn('没有其他站点可作参照', text)

    def test_feedback_and_restricted_http_response_are_distinct(self):
        for code, suggestion in [(401, '登录'), (402, '额度'), (403, '有权'), (407, '代理认证'), (429, '暂停重试')]:
            with self.subTest(code=code):
                c = case()
                c['attempts'][0]['samples'][-1] = sample(probe(http=code), phase='after')
                self.assertEqual(assess_reproduction(c)['status'], 'unverified')
                self.assertIn(suggestion, assess_reproduction(c)['next_step'])
                self.assertIn(suggestion, assess_reproduction(case('failure', f'报错{code}了'))['next_step'])
                c['attempts'][0]['outcome'] = 'success'
                self.assertEqual(assess_reproduction(c)['status'], 'confirmed_recovered')
                self.assertIn('保留当前设置', assess_reproduction(c)['next_step'])

    def test_confirmed_success_supersedes_previous_repair_steps(self):
        clean, preview, _ = _prepare_share(dict(samples=[sample(probe(http=0))],
            reproduction=case('success'), reproduction_history=[case('failure', 'HTTP 429')]))
        self.assertEqual(clean['remedies'], [])
        self.assertIn('历史复现', preview['ai_chat_text'])
        self.assertIn('保留当前设置', preview['ai_chat_text'])
        self.assertNotIn('暂停重试', preview['ai_chat_text'])
        self.assertNotIn('首轮 1–3', preview['ai_chat_text'])
