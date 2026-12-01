import tempfile
import unittest

from netlens.manager import Manager
from netlens.remedies import remedies


DIRECT = 'no_explicit_proxy'
PROXY = 'explicit_proxy'


def probe(code, target='https://one.example/', route=DIRECT, http=0):
    return dict(target=target, route=route, http_code=http, returncode=code)


def sample(*probes, fp=None, evidence=()):
    return dict(probes=list(probes), fingerprint=fp or {}, evidence=list(evidence))


class RemediesTest(unittest.TestCase):
    def hits(self, data, session=None):
        found = remedies(data, session)
        for item in found:
            for key in ('title', 'evidence', 'gui_steps', 'explanation', 'undo', 'verify'):
                self.assertTrue(item[key])
            self.assertIn(item['risk'], ('低', '中'))
            for command in item['commands']:
                self.assertIsInstance(command['needs_admin'], bool)
                self.assertTrue(command['note'])
        return {item['id']: item for item in found}

    def test_malformed_fields_skip_only_dependent_remedies(self):
        proxy = dict(HTTPEnable='1', HTTPProxy='localhost', HTTPPort='7890')
        route_error = dict(id='route4', status='unknown', error='route: not in table')
        for invalid in ('未知', 1, [], None):
            for key in ('系统代理', 'IPv4 默认路由', '本进程代理变量'):
                with self.subTest(key=key, invalid=invalid):
                    fp = {key: invalid, 'TCP 监听地址': []}
                    self.assertEqual(set(self.hits(sample(probe(60), fp=fp, evidence=[route_error]))),
                                     {'check_clock'})
        for listeners in (None, '本机:7890', {}, [None], ['*:65536']):
            with self.subTest(listeners=listeners):
                fp = {'系统代理': proxy, '本进程代理变量': {'https_proxy': 'localhost:7890'},
                      'TCP 监听地址': listeners}
                self.assertEqual(set(self.hits(sample(probe(60), fp=fp))), {'check_clock'})

    def test_malformed_tunnel_fields_are_unknown(self):
        for interface, processes in ((None, []), ([], []), (123, []), ('utun0', {}),
                                     ('utun0', '未记录'), ('utun0', None)):
            with self.subTest(interface=interface, processes=processes):
                fp = {'IPv4 默认路由': {'interface': interface}, '可见代理进程': processes}
                self.assertFalse(remedies(sample(fp=fp)))

    def test_manager_can_present_and_list_legacy_fingerprints(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = Manager(directory)
            for index, fp in enumerate(('旧版摘要', {'系统代理': '未知', 'IPv4 默认路由': 'en0'})):
                record = sample(probe(60), fp=fp)
                record['timestamp'] = f'2026-12-01T12:0{index}:00+08:00'
                manager.samples.append(record)
                manager._append('sample', record)
            state = manager.state()
            self.assertEqual(state['sessions'][0]['count'], 2)
            self.assertEqual(state['session_assessment']['sample_count'], 2)
            for item in state['samples']:
                self.assertEqual([r['id'] for r in item['remedies']], ['check_clock'])
            reopened = Manager(directory)
            self.assertEqual(reopened.sessions()[0]['count'], 2)
            self.assertEqual(reopened.history(manager.session_id)['samples'], state['samples'])

    def test_stale_system_proxy(self):
        for protocol, switch, host in [('HTTP', 'webproxy', 'localhost'), ('HTTPS', 'securewebproxy', '::1'),
                                       ('SOCKS', 'socksfirewallproxy', '127.0.0.2')]:
            fields = {protocol + 'Enable': '1', protocol + 'Proxy': host, protocol + 'Port': '7890'}
            fp = {'系统代理': fields, 'TCP 监听地址': ['*:17890']}
            item = self.hits(sample(fp=fp))['stale_system_proxy']
            self.assertEqual([cmd['cmd'] for cmd in item['commands']], [f'networksetup -set{switch}state "Wi-Fi" off'])

    def test_explicit_proxy_response_vetoes_stale_system_proxy(self):
        fp = {'系统代理': dict(HTTPEnable='1', HTTPProxy='127.0.0.1', HTTPPort='7897'), 'TCP 监听地址': []}
        failed = probe(7, route=PROXY)
        for http, code in ((200, 0), (407, 0), (503, 0), (200, 28)):
            with self.subTest(http=http, code=code):
                replied = probe(code, target='https://two.example/', route=PROXY, http=http)
                self.assertNotIn('stale_system_proxy', self.hits(sample(failed, replied, fp=fp)))
        self.assertIn('stale_system_proxy', self.hits(sample(failed, probe(0, http=200), fp=fp)))
        for address in ('127.0.0.1:7897', '[::1]:7897', '*:7897'):
            fp['TCP 监听地址'] = [address]
            self.assertNotIn('stale_system_proxy', self.hits(sample(failed, fp=fp)))

    def test_incomplete_system_socket_table_cannot_establish_missing_listener(self):
        fp = {'系统代理': dict(HTTPEnable='1', HTTPProxy='127.0.0.1', HTTPPort='7897'), 'TCP 监听地址': []}
        evidence = [dict(id='listeners', status='ok'), dict(id='netstat_listeners', status='unknown')]
        self.assertNotIn('stale_system_proxy', self.hits(sample(probe(7, route=PROXY), fp=fp, evidence=evidence)))

    def test_success_exempts_only_the_tested_proxy_port(self):
        fields = dict(HTTPEnable='1', HTTPProxy='127.0.0.1', HTTPPort='7890',
                      HTTPSEnable='1', HTTPSProxy='127.0.0.1', HTTPSPort='7897')
        fp = {'系统代理': fields, 'TCP 监听地址': []}
        replied = dict(probe(0, route=PROXY, http=200), proxy_source='manual',
                       proxy_address='http://127.0.0.1:7897')
        remedy = self.hits(sample(replied, fp=fp))['stale_system_proxy']
        self.assertIn('7890', remedy['evidence'])
        self.assertNotIn('7897', remedy['evidence'])
        self.assertEqual([c['cmd'] for c in remedy['commands']], ['networksetup -setwebproxystate "Wi-Fi" off'])
        fields['HTTPEnable'] = '0'
        replied['proxy_source'] = 'system'
        self.assertNotIn('stale_system_proxy', self.hits(sample(replied, fp=fp)))

    def test_older_proxy_label_or_fact_identifies_responsive_port(self):
        fp = {'系统代理': dict(HTTPEnable='1', HTTPProxy='localhost', HTTPPort='7890'), 'TCP 监听地址': []}
        for label, fact in [('指定本机代理 http://127.0.0.1:7897', None),
                            ('通过本机代理（手动填写）socks5h://[::1]:7897', None),
                            ('指定代理', 'http://localhost:7897')]:
            with self.subTest(label=label):
                data = sample(dict(probe(28, route=PROXY, http=200), label=label), fp=fp)
                data['facts'] = [{'id': 'proxy_test', 'value': fact}]
                self.assertIn('stale_system_proxy', self.hits(data))

    def test_reachable_proxy_suppresses_dhcp_even_without_ipv4_route(self):
        data = sample(probe(28), probe(0, route=PROXY, http=200))
        hits = self.hits(data)
        self.assertIn('direct_path_failure', hits)
        self.assertNotIn('renew_network', hits)
        data['fingerprint']['IPv4 默认路由'] = {}
        data['evidence'] = [dict(id='route4', status='unknown', error='route: not in table')]
        self.assertNotIn('renew_network', self.hits(data))

    def test_system_proxy_requires_complete_local_evidence(self):
        fields = dict(HTTPEnable='1', HTTPProxy='127.0.0.1', HTTPPort='7890')
        for changed, listeners in [({}, ['*:7890']), ({'HTTPEnable': '0'}, []), ({'HTTPPort': 'bad'}, []),
                                   ({'HTTPProxy': 'proxy.example'}, []), ({}, None)]:
            self.assertNotIn('stale_system_proxy', self.hits(sample(fp={'系统代理': dict(fields, **changed),
                                                                      'TCP 监听地址': listeners})))
        self.assertFalse(self.hits(sample(fp={'系统代理': fields, 'TCP 监听地址': []},
                                          evidence=[dict(id='listeners', status='unknown')])))

    def test_tunnel_without_visible_proxy(self):
        for iface in ('utun0', 'tun5', 'tap2'):
            fp = {'IPv4 默认路由': {'interface': iface}, '可见代理进程': []}
            hits = self.hits(sample(probe(28), probe(7, 'https://two.example/'), fp=fp))
            self.assertTrue(hits['tunnel_route']['commands'])
            self.assertNotIn('renew_network', hits)

    def test_tunnel_requires_both_observations(self):
        for fp in [{'IPv4 默认路由': {'interface': 'utun1'}},
                   {'IPv4 默认路由': {'interface': 'utun1'}, '可见代理进程': ['Surge']},
                   {'IPv4 默认路由': {'interface': 'en0'}, '隧道接口': ['utun0'], '可见代理进程': []}]:
            self.assertNotIn('tunnel_route', self.hits(sample(fp=fp)))
        self.assertNotIn('tunnel_route', self.hits(sample(fp={'IPv4 默认路由': {'interface': 'utun0'}, '可见代理进程': []},
                                                         evidence=[dict(id='processes', status='unknown')])))

    def test_dns_only_with_another_reachable_target(self):
        item = self.hits(sample(probe(6), probe(0, 'https://two.example/', http=403)))['dns_failure']
        self.assertTrue(item['commands'][0]['needs_admin'])
        self.assertIn('Wi-Fi empty', item['undo'])

    def test_dns_requires_other_site_and_no_other_failure(self):
        for data in [sample(probe(6)), sample(probe(6), probe(0, route=PROXY, http=200)),
                     sample(probe(6), probe(28), probe(0, 'https://two.example/', http=200))]:
            self.assertNotIn('dns_failure', self.hits(data))

    def test_renew_network_on_tcp_or_confirmed_missing_route(self):
        for data in [sample(probe(7), probe(28, 'https://two.example/')),
                     sample(fp={'IPv4 默认路由': {}}, evidence=[dict(id='route4', status='unknown', error='route: not in table')])]:
            self.assertIn('renew_network', self.hits(data))

    def test_renew_network_requires_complete_route_or_probe_evidence(self):
        for data in [sample(fp={'IPv4 默认路由': {}}, evidence=[dict(id='route4', status='unknown', error='无法运行')]),
                     sample(probe(28), probe(0, 'https://two.example/', http=200)),
                     sample(probe(7), probe(7, 'https://two.example/', PROXY)), sample(probe(60))]:
            self.assertNotIn('renew_network', self.hits(data))

    def test_proxy_failure_same_target(self):
        self.assertIn('proxy_path_failure', self.hits(sample(probe(63, http=200), probe(7, route=PROXY))))

    def test_proxy_failure_requires_paired_different_results(self):
        for data in [sample(probe(0, http=200), probe(7, 'https://two.example/', PROXY)),
                     sample(probe(28, http=200), probe(7, route=PROXY))]:
            self.assertNotIn('proxy_path_failure', self.hits(data))

    def test_direct_failure_same_target(self):
        self.assertIn('direct_path_failure', self.hits(sample(probe(28), probe(0, route=PROXY, http=302))))

    def test_direct_failure_requires_paired_different_results(self):
        for data in [sample(probe(28), probe(0, 'https://two.example/', PROXY, 200)),
                     sample(probe(28), probe(28, route=PROXY, http=200))]:
            self.assertNotIn('direct_path_failure', self.hits(data))

    def test_tls_and_certificate(self):
        self.assertTrue(self.hits(sample(probe(60)))['check_clock']['commands'][0]['needs_admin'])
        self.assertNotIn('check_clock', self.hits(sample(probe(35))))

    def test_clock_not_suggested_for_other_failure(self):
        self.assertNotIn('check_clock', self.hits(sample(probe(28))))

    def test_working_system_proxy_only_has_conditional_app_advice(self):
        fp = {'系统代理': dict(HTTPSEnable='1', HTTPSProxy='127.0.0.1', HTTPSPort='7897'),
              'TCP 监听地址': [], '本进程代理变量': {'https_proxy': 'http://127.0.0.1:7897'},
              'IPv4 默认路由': {'interface': 'utun3'}, '可见代理进程': []}
        for curl in (6, 28, 35, 60):
            with self.subTest(curl=curl):
                replied = dict(probe(0, route=PROXY, http=200), proxy_source='system',
                               proxy_address='http://127.0.0.1:7897', system_proxy_for_target=True)
                data = sample(probe(curl), replied, probe(0, 'https://two.example/', http=200), fp=fp)
                found = self.hits(data)
                self.assertEqual(set(found), {'direct_path_failure'})
                self.assertIn('使用系统代理', str(found['direct_path_failure']['gui_steps']))
                self.assertIn('若 App', found['direct_path_failure']['title'])
                self.assertFalse(found['direct_path_failure']['commands'])

    def test_application_restrictions_do_not_validate_switching_to_proxy_or_dhcp(self):
        for http, code in ((401, 0), (403, 0), (407, 0), (429, 0), (503, 0), (200, 28)):
            with self.subTest(http=http, code=code):
                found = self.hits(sample(probe(28), probe(28, 'https://two.example/'),
                                         probe(code, route=PROXY, http=http)))
                self.assertNotIn('direct_path_failure', found)
                self.assertNotIn('renew_network', found)
        # TLS 校验走到了证书阶段，本机缺少租约无法解释这个结果。
        self.assertNotIn('renew_network', self.hits(sample(probe(28), probe(28, 'https://two.example/'),
                                                           probe(60, route=PROXY))))

    def test_site_and_tunnel_evidence_do_not_infer_machine_outage(self):
        fp = {'IPv4 默认路由': {'interface': 'utun3'}, '可见代理进程': []}
        for data in [sample(fp=fp), sample(probe(0, http=200), fp=fp),
                     sample(probe(28), probe(7, 'https://one.example/path'), fp=fp)]:
            self.assertNotIn('tunnel_route', self.hits(data))
            self.assertNotIn('renew_network', self.hits(data))

    def test_command_for_manual_proxy_uses_actual_scheme_host_and_port(self):
        for target, address, expected in [
            ('https://one.example/', 'socks5h://[::1]:1080', 'export https_proxy="socks5h://[::1]:1080"'),
            ('http://one.example/', 'http://127.0.0.2:7897', 'export http_proxy="http://127.0.0.2:7897"'),
            ('https://one.example/', '', None),
            ('https://one.example/', 'http://user:pass@localhost:7897', None),
            ('https://one.example/', 'socks5h://[::1%unexpected]:1080', None),
        ]:
            with self.subTest(target=target, address=address):
                explicit = dict(probe(0, target, PROXY, 200), proxy_source='manual', proxy_address=address)
                item = self.hits(sample(probe(28, target), explicit))['direct_path_failure']
                self.assertEqual([c['cmd'] for c in item['commands']], [expected] if expected else [])
                self.assertNotIn('<端口>', str(item))

    def test_local_clock_and_dns_changes_require_local_evidence(self):
        other = probe(0, 'https://two.example/', http=200)
        # 在代理端解析失败不能据此调整 Mac 的 DNS。
        self.assertNotIn('dns_failure', self.hits(sample(probe(6, route=PROXY), other)))
        for code, remedy in ((6, 'dns_failure'), (60, 'check_clock')):
            via_manual = dict(probe(0, route=PROXY, http=200), proxy_source='manual')
            self.assertNotIn(remedy, self.hits(sample(probe(code), via_manual, other)))
            self.assertIn(remedy, self.hits(sample(probe(code), other)))

    def test_failing_manual_comparison_does_not_prompt_system_proxy_changes(self):
        failed = dict(probe(7, route=PROXY), proxy_source='manual', proxy_differs_from_system=True)
        advice = self.hits(sample(probe(0, http=200), failed))['proxy_path_failure']
        self.assertIn('恢复自动跟随', str(advice['gui_steps']))
        self.assertNotIn('关闭系统代理', str(advice))

    def test_clear_only_variables_pointing_to_unresponsive_ports(self):
        fp = {'TCP 监听地址': [], '本进程代理变量': {'http_proxy': 'http://127.0.0.1:7897',
                                                'HTTPS_PROXY': 'http://127.0.0.1:7890'}}
        replied = dict(probe(0, route=PROXY, http=407), proxy_address='http://127.0.0.1:7897')
        item = self.hits(sample(replied, fp=fp))['stale_proxy_env']
        self.assertEqual(item['commands'][0]['cmd'], 'unset HTTPS_PROXY')
        del replied['proxy_address']
        self.assertNotIn('stale_proxy_env', self.hits(sample(replied, fp=fp)))

    def test_stale_proxy_variables(self):
        for value in ['http://localhost:7890', 'socks5h://[::1]:7890', '127.0.0.1:7890']:
            data = sample(fp={'TCP 监听地址': [], '本进程代理变量': {'HTTPS_PROXY': value}})
            self.assertIn('stale_proxy_env', self.hits(data))

    def test_proxy_variables_require_valid_visible_ports(self):
        for key, value, ports in [('no_proxy', 'localhost:7890', []), ('HTTPS_PROXY', 'http://remote.example:7890', []),
                                  ('all_proxy', 'http://[bad:port', []), ('http_proxy', 'localhost:7890', None),
                                  ('http_proxy', 'localhost:7890', ['[::1]:7890'])]:
            self.assertNotIn('stale_proxy_env', self.hits(sample(fp={'TCP 监听地址': ports, '本进程代理变量': {key: value}})))

    def test_pin_node(self):
        session = dict(pattern='intermittent', triggers=[dict(changes=['策略组：选择发生变化'])])
        self.assertIn('pin_proxy_node', self.hits(sample(), session))

    def test_pin_requires_intermittent_and_selection_change(self):
        for pattern, changes in [('stable_ok', ['策略组：选择发生变化']), ('intermittent', ['代理软件模式：已变化']),
                                 ('intermittent', ['DNS 解析器：新增 节点.example'])]:
            self.assertNotIn('pin_proxy_node', self.hits(sample(), dict(pattern=pattern, triggers=[dict(changes=changes)])))
        self.assertNotIn('pin_proxy_node', self.hits(sample()))
