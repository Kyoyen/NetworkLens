import unittest

from netlens.diagnosis import assess, assess_session, probe_outcome


DIRECT = 'no_explicit_proxy'
PROXY = 'explicit_proxy'


def probe(target='甲', route=DIRECT, ok=True, latency=None):
    return dict(target=target, route=route, http_code=200 if ok else 0,
                returncode=0 if ok else 7, latency_ms=latency)


def sample(index, probes, fingerprint=None):
    return dict(timestamp=f'2026-12-01T08:0{index}:00+08:00', probes=probes,
                fingerprint=fingerprint or {}, summary={'title': f'第{index}轮状态'})


def session(*rounds):
    return assess_session([sample(i, probes) for i, probes in enumerate(rounds)], [])


class SessionPatterns(unittest.TestCase):
    def test_stable_ok(self):
        result = session(*[[probe()]] * 3)
        self.assertEqual((result['pattern'], result['scope']), ('stable_ok', 'none'))
        self.assertTrue(result['enough'])
        self.assertEqual(result['started'], sample(0, [])['timestamp'])
        self.assertEqual(result['ended'], sample(2, [])['timestamp'])

    def test_persistent_fail(self):
        self.assertEqual(session(*[[probe(ok=False)]] * 3)['pattern'], 'persistent_fail')

    def test_recovered(self):
        self.assertEqual(session([probe(ok=False)], [probe()], [probe()])['pattern'], 'recovered')

    def test_degrading(self):
        self.assertEqual(session([probe()], [probe(ok=False)], [probe(ok=False)])['pattern'], 'degrading')

    def test_intermittent(self):
        self.assertEqual(session([probe()], [probe(ok=False)], [probe()])['pattern'], 'intermittent')

    def test_insufficient(self):
        for rounds in ([], [[probe()]], [[probe()], [probe(ok=False)]]):
            with self.subTest(rounds=len(rounds)):
                result = session(*rounds)
                self.assertEqual(result['pattern'], 'insufficient')
                self.assertFalse(result['enough'])
                self.assertIn('样本不足，至少观察 3 轮', result['explanation'])

    def test_missing_round_is_unknown(self):
        self.assertEqual(session([], [probe()], [probe()])['pattern'], 'insufficient')


class SessionScope(unittest.TestCase):
    def test_majority_all_targets(self):
        partial = [probe(), probe('乙', ok=False)]
        full = [probe(ok=False), probe('乙', ok=False)]
        self.assertEqual(session(full, partial, full)['scope'], 'all_targets')

    def test_single_target(self):
        row = [probe(), probe('乙', ok=False)]
        self.assertEqual(session(*[row] * 3)['scope'], 'single_target')

    def test_proxy_path_only(self):
        row = [probe(), probe(route=PROXY, ok=False)]
        self.assertEqual(session(*[row] * 3)['scope'], 'proxy_path_only')

    def test_direct_path_only(self):
        row = [probe(ok=False), probe(route=PROXY)]
        self.assertEqual(session(*[row] * 3)['scope'], 'direct_path_only')

    def test_mixed_scope(self):
        result = session([probe(), probe('乙', ok=False)], [probe(ok=False), probe('乙')], [probe()])
        self.assertEqual(result['scope'], 'none')

    def test_equal_split_is_not_majority(self):
        result = session([probe(), probe('乙')], [probe(), probe('乙', ok=False)],
                         [probe(ok=False), probe('乙', ok=False)])
        self.assertEqual(result['scope'], 'none')


class SessionEvidence(unittest.TestCase):
    def test_http_reachability(self):
        for http, curl, expected in [(200, 0, True), (301, 0, True), (401, 0, True),
                                     (403, 0, True), (407, 0, True), (429, 0, True),
                                     (200, 63, True), (0, 63, False), (200, 28, False),
                                     (500, 0, False), (404, 0, False)]:
            with self.subTest(http=http, curl=curl):
                self.assertIs(probe_outcome({'http_code': http, 'returncode': curl}, [])[1], expected)

    def test_legacy_evidence(self):
        p = probe()
        p.pop('returncode')
        self.assertEqual(probe_outcome(p, [{'id': 'probe_' + DIRECT + '_甲', 'returncode': 28}]),
                         ('body_timeout', False))

    def test_target_statistics(self):
        rows = [[probe(ok=ok, latency=latency)] for ok, latency in
                [(True, 0), (False, None), (False, 10), (True, 20)]]
        target = session(*rows)['targets']['甲|' + DIRECT]
        self.assertEqual(target, dict(success_rate=.5, fail_count=2, longest_fail_streak=2,
                                      first_state='ok', last_state='ok', main_error='tcp',
                                      latency=dict(p50=10, p95=19, max=20)))

    def test_absence_breaks_failure_streak(self):
        r = session([probe(ok=False)], [probe('乙')], [probe(ok=False)])['targets']['甲|' + DIRECT]
        self.assertEqual(r['longest_fail_streak'], 1)
        self.assertIsNone(r['latency']['p95'])

    def test_onset_changes_and_unchanged_onset(self):
        def fp(dns, mode, node):
            return {'DNS 解析器': [dns], '代理软件模式与策略组': [
                {'app': '代理', 'mode': mode, 'groups': [{'name': '选择', 'selected': node}]}]}
        rows = [sample(i, [probe(ok=ok)], fingerprint) for i, (ok, fingerprint) in enumerate([
            (True, fp('甲', '规则', '一')), (False, fp('乙', '全局', '二')),
            (False, fp('丙', '全局', '二')), (True, fp('丙', '规则', '二')), (False, fp('丙', '规则', '二'))])]
        triggers = assess_session(rows, [])['triggers']
        self.assertEqual([item['timestamp'] for item in triggers], [rows[1]['timestamp'], rows[4]['timestamp']])
        changes = ' '.join(triggers[0]['changes'])
        for key in ['DNS 解析器', '代理软件模式', '策略组']:
            self.assertIn(key, changes)
        self.assertEqual(triggers[1]['changes'], [])

    def test_notes_bracket_with_timezones_and_missing_neighbor(self):
        samples = [sample(i, [probe()]) for i in range(3)]
        events = [dict(timestamp='2026-12-01T00:00:30+00:00', title='人工标记'),
                  dict(timestamp='2026-12-01T00:02:00+00:00', title='人工标记'),
                  dict(timestamp='2026-12-01T00:02:30+00:00', title='变化')]
        notes = assess_session(samples, events)['notes']
        self.assertEqual([(n['before'], n['after']) for n in notes],
                         [('第0轮状态', '第1轮状态'), ('第2轮状态', None)])

    def test_single_snapshot_note(self):
        self.assertEqual(assess(sample(0, [probe()]))['snapshot_note'],
                         '这是单次快照，无法判断偶发问题；如果故障时有时无，请使用持续观察。')

class SystemProxyObservation(unittest.TestCase):
    def setUp(self):
        self.controls = [probe(ok=False), dict(probe(route=PROXY), system_proxy_for_target=True)]

    def test_expected_split_is_stable_with_raw_failure_streak_and_current_note(self):
        rows = [sample(i, self.controls) for i in range(3)]
        result = assess_session(rows, [dict(timestamp=rows[1]['timestamp'], title='人工标记')])
        self.assertEqual((result['pattern'], result['scope'], result['level']), ('stable_ok', 'none', 'ok'))
        self.assertEqual(result['triggers'], [])
        self.assertIn('对照', result['explanation'])
        self.assertEqual(result['targets']['甲|' + DIRECT]['longest_fail_streak'], 3)
        self.assertEqual(result['targets']['甲|' + PROXY]['success_rate'], 1)
        self.assertEqual(result['notes'][0]['before'], assess(rows[1])['title'])

    def test_failed_system_path_counts_even_if_control_works(self):
        broken = [probe(), dict(probe(route=PROXY, ok=False), system_proxy_for_target=True)]
        result = session(self.controls, broken, self.controls)
        self.assertEqual((result['pattern'], result['scope']), ('intermittent', 'proxy_path_only'))
        self.assertEqual(len(result['triggers']), 1)

    def test_only_one_tested_target_cannot_implicate_the_whole_network(self):
        self.assertEqual(session(*[[probe(ok=False)]] * 3)['scope'], 'single_target')

    def test_proxy_authentication_means_a_response_not_site_success(self):
        auth = [probe(ok=False), dict(probe(route=PROXY), system_proxy_for_target=True, http_code=407)]
        result = session(auth, auth, auth)
        self.assertEqual(result['pattern'], 'stable_ok')
        self.assertEqual(result['level'], 'warn')
        self.assertIn('407', result['explanation'])
        self.assertIn('目标网站访问尚未验证', result['explanation'])
        self.assertEqual(result['targets']['甲|' + PROXY]['success_rate'], 1)
