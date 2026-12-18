import copy
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from netlens.report import export_report, share_preview


def fixture():
    target = 'https://alice:secret@private.corp.example.com/private-project/client-42?token=SIGNATURE'
    sample = {
        'timestamp': '2026-11-16T12:00:00+08:00', 'duration_ms': 6100,
        'facts': [
            {'id': 'default_route', 'label': '默认路由', 'value': 'utun9', 'level': 'ok'},
            {'id': 'vpn_services', 'label': 'VPN 服务', 'value': 'Acme Internal Team · 已连接', 'level': 'ok'},
            {'id': 'dns', 'label': 'DNS 服务器', 'value': '192.168.2.3', 'level': 'ok'},
        ],
        'probes': [{'target': target, 'route': 'no_explicit_proxy', 'http_code': 200,
                    'returncode': 28, 'status': 'warn', 'latency_ms': 6001,
                    'detail': 'raw-only-phrase UserName Private Person', 'proxy_source': 'none'}],
        'evidence': [{'id': 'probe_no_explicit_proxy_' + target, 'label': '网址请求 ' + target,
                      'status': 'warn', 'returncode': 28, 'duration_ms': 6001,
                      'command': 'curl ' + target,
                      'output': 'HostName = MyPrivateMac\nhttps://private.corp.example.com/more-secret-project\nAuthorization: Bearer BIG_SECRET_TOKEN\nCookie: secret_cookie\n',
                      'error': 'raw-only-error private_person'}],
        'fingerprint': {
            '系统代理': {'HTTPEnable': '1', 'HTTPProxy': 'corp-proxy', 'HTTPPort': '7890',
                       'ProxyAutoConfigURLString': 'https://subscription.example.com/s/abc?token=PAC_SECRET'},
            '系统 VPN 服务': [{'name': 'Acme Internal Team', 'status': 'Connected'}],
            'IPv4 默认路由': {'interface': 'utun9', 'gateway': '192.168.2.3'},
            '目标系统解析': {'private.corp.example.com': ['192.168.2.3']},
            '探测状态': {target + '|no_explicit_proxy': '200:warn:28'},
            '接口连接状态': {'en0': ['inet 192.168.2.3 netmask 0xffffff00', 'status: active']},
        },
    }
    return {'session_id': 'local-session-id', 'samples': [sample], 'events': [
        {'timestamp': sample['timestamp'], 'title': '人工标记', 'detail': 'note-only-person-secret'},
        {'timestamp': sample['timestamp'], 'title': '状态变化', 'detail': 'Acme Internal Team changed'},
    ]}


def runtime_fixture():
    # Use the actual selective controller adapter, with synthetic private values.
    from netlens.proxy_runtime import snapshot
    responses = {
        '/configs': {'mode': 'rule', 'secret': 'CONTROLLER_SECRET'},
        '/proxies': {'proxies': {
            'Company Strategy': {'type': 'Selector', 'now': 'Private Node HK', 'server': 'NODE_SERVER_SECRET'},
            'Private Node HK': {'type': 'Shadowsocks', 'password': 'NODE_PASSWORD'},
        }},
        '/connections': {'connections': [
            {'metadata': {'host': 'history.corp.example.com', 'destinationIP': '203.0.113.21', 'destinationPort': '443', 'network': 'tcp'},
             'rule': 'DomainSuffix', 'rulePayload': 'corp.example.com', 'chains': ['Private Node HK', 'Company Strategy'], 'start': '2026-11-16T11:59:52+08:00'},
            {'metadata': {'host': 'internal-console', 'destinationIP': '192.168.3.5', 'destinationPort': '8443', 'network': 'tcp'},
             'rule': 'RuleSet', 'rulePayload': 'https://user:pass@private.example.com/secret-project?token=RULE_SECRET', 'chains': ['DIRECT'], 'start': '2026-11-16T11:59:58+08:00'},
        ]},
    }
    client = snapshot('Stash', 'http://127.0.0.1:9090', 'CONTROLLER_SECRET', lambda endpoint, secret, path: responses[path])
    data = fixture()
    data['samples'][0]['proxy_runtime'] = {'captured_at': '2026-11-16T12:00:00+08:00', 'clients': [client,
        {'app': 'Clash Verge Rev', 'status': 'unknown', 'mode': '', 'groups': [], 'connections': [], 'reason': '控制地址未取得', 'manual_steps': ['打开软件核对模式。']}],
        'limitations': ['仅代表采集瞬间可见连接。']}
    return data


class ShareTests(unittest.TestCase):
    def archive(self, data, options=None):
        with tempfile.TemporaryDirectory() as folder:
            path = export_report(data, folder, options=options)
            with zipfile.ZipFile(path) as z:
                return {name: z.read(name).decode() for name in z.namelist()}

    def test_opted_in_chinese_notes_and_logs_hide_credentials(self):
        data = fixture()
        lines = ('失败Bearer SYNTH_BEARER', '授权 Basic ZmFrZV9vbmx5', '密码：SYNTH_PASS',
                 'Authorization：SYNTH_AUTH', '见 /Users/Example/Desktop/SYNTH_FILE')
        data['events'][0].update(title='故障备注', detail='复现标记 ' + '\n'.join(lines))
        data['samples'][0]['evidence'][0]['output'] = '日志标记 ' + '\n'.join(lines)
        options = dict(include_domains=True, include_notes=True, include_raw=True)
        files = self.archive(data, options)
        for marker in ('复现标记', '日志标记'):
            self.assertIn(marker, files['evidence.json'])
        for secret in ('SYNTH_', 'ZmFrZV9vbmx5'):
            self.assertNotIn(secret, '\n'.join(files.values()))
        for line in lines[:-1]:
            with self.assertRaises(ValueError):
                share_preview(data, dict(context=line))

    def test_default_does_not_leak_identifiers_or_raw_text(self):
        files = self.archive(fixture())
        text = '\n'.join(files.values())
        for private in ['private.corp.example.com', 'private-project', 'client-42', 'SIGNATURE',
                        '192.168.2.3', 'Acme Internal Team', 'corp-proxy', 'subscription.example.com',
                        'PAC_SECRET', 'BIG_SECRET_TOKEN', 'secret_cookie', 'MyPrivateMac',
                        'raw-only-phrase', 'raw-only-error', 'note-only-person-secret', 'local-session-id']:
            self.assertNotIn(private, text, private)
        data = json.loads(files['evidence.json'])
        self.assertEqual(len(data['events']), 2)
        self.assertEqual(data['events'][0]['timestamp'], '2026-11-16T12:00:00+08:00')
        self.assertIn('未分享', data['events'][0]['detail'])
        self.assertNotIn('output', data['samples'][0]['evidence'][0])
        self.assertEqual(data['samples'][0]['evidence'][0]['returncode'], 28)
        self.assertIn('utun9', text)
        self.assertIn('7890', text)
        self.assertIn('[局域网IP-1]', text)
        self.assertIn('HTTP 200', files['问题描述.txt'])
        self.assertIn('curl 错误码 28', files['问题描述.txt'])
        self.assertIn('网页内容未在 6 秒内下载完', files['求助报告.md'])

    def test_search_uses_only_controlled_fields_for_all_profiles(self):
        data = fixture()
        data['samples'][0]['assessment'] = {'issues': [{'search_terms': 'SENSITIVE_NEW_TERM'}]}
        for options in [{}, {'include_domains': True, 'include_raw': True, 'include_notes': True,
                            'context': 'Search for name Alice at private.corp.example.com'}]:
            text = share_preview(data, options)['search_text']
            self.assertIn('HTTP 200', text)
            self.assertIn('curl 28', text)
            self.assertIn('网页下载超时', text)
            for private in ['Alice', 'private.corp.example.com', 'SENSITIVE_NEW_TERM', '192.168', 'Acme']:
                self.assertNotIn(private, text)

    def test_domains_opt_in_never_keeps_paths_or_credentials(self):
        files = self.archive(fixture(), {'include_domains': True, 'include_raw': True, 'include_notes': True})
        text = '\n'.join(files.values())
        self.assertIn('private.corp.example.com', text)
        self.assertIn('note-only-person-secret', text)
        self.assertIn('raw-only-error', text)
        for private in ['private-project', 'client-42', 'more-secret-project', 'SIGNATURE', 'secret_cookie',
                        'BIG_SECRET_TOKEN', 'subscription.example.com', 'PAC_SECRET', 'MyPrivateMac', 'Acme Internal Team']:
            self.assertNotIn(private, text, private)
        self.assertIn('自由文字', files['分享内容说明.json'])

    def test_preview_matches_every_shared_text_and_does_not_modify_input(self):
        data = fixture()
        before = copy.deepcopy(data)
        options = {'context': 'https://private.corp.example.com/client-A Login failed'}
        preview = share_preview(data, options)
        files = self.archive(data, options)
        for name, key in [('搜索关键词.txt', 'search_text'), ('问题描述.txt', 'question_text'), ('交给Agent.md', 'agent_prompt')]:
            self.assertEqual(files[name], preview[key])
            self.assertIn(preview[key], preview['preview_text'])
        self.assertIn(files['evidence.json'], preview['preview_text'])
        self.assertEqual(json.loads(files['分享内容说明.json']), {'scope': preview['scope'], 'privacy': preview['privacy']})
        self.assertIn('Login failed', files['问题描述.txt'])
        self.assertNotIn('client-A', '\n'.join(files.values()))
        self.assertEqual(data, before)

    def test_credentials_in_context_are_rejected_for_preview_and_all_exports(self):
        data = fixture()
        for context in ('Login failed; token=PRIVATE_CONTEXT', 'Cookie: session=abc',
                        'Set-Cookie: sid=abc', 'https://subscription.example.com/subscribe',
                        'https://example.com/path?%74oken%3DPRIVATE_CONTEXT',
                        'https://user:password@example.com/'):
            with self.subTest(context=context), tempfile.TemporaryDirectory() as folder:
                options = {'context': context}
                with self.assertRaisesRegex(ValueError, '请移除凭据'):
                    share_preview(data, options)
                for fmt in ('zip', 'md', 'html'):
                    with self.assertRaisesRegex(ValueError, '请移除凭据'):
                        export_report(data, folder, fmt, options)
                self.assertEqual(list(Path(folder).iterdir()), [])

    def test_http_errors_are_not_reported_as_disconnects(self):
        data = fixture()
        for http in [401, 403]:
            data['samples'][0]['probes'][0].update(http_code=http, returncode=0)
            preview = share_preview(data)
            self.assertIn('HTTP ' + str(http), preview['search_text'])
            self.assertIn('HTTP ' + str(http), preview['question_text'])
            self.assertNotIn('未收到 HTTP 响应', preview['question_text'])

    def test_secret_keys_and_json_text_are_cleaned(self):
        data = fixture()
        data['samples'][0]['evidence'][0]['output'] = '\n'.join([
            '{"access_token": "SENSITIVE_TOKEN"}', 'Bearer SENSITIVE_BEARER',
            'github_pat_' + 'A' * 30, 'sk-' + 'S' * 30,
            '-----BEGIN PRIVATE KEY-----\nPRIVATE_KEY_BODY\n-----END PRIVATE KEY-----',
            'private-device.local /Users/Alice/Documents/projectX',
        ])
        data['samples'][0]['fingerprint']['本进程代理变量'] = {'password': 'SENSITIVE_PASSWORD'}
        text = '\n'.join(self.archive(data, {'include_raw': True, 'include_domains': True}).values())
        for secret in ['SENSITIVE_TOKEN', 'SENSITIVE_BEARER', 'A' * 30, 'S' * 30,
                       'PRIVATE_KEY_BODY', 'private-device.local', 'Alice', 'projectX', 'SENSITIVE_PASSWORD']:
            self.assertNotIn(secret, text, secret)

    def test_export_files_do_not_overwrite_between_profiles(self):
        with tempfile.TemporaryDirectory() as folder:
            a = export_report(fixture(), folder)
            b = export_report(fixture(), folder, options={'include_raw': True})
            self.assertNotEqual(a, b)
            self.assertTrue(a.is_file() and b.is_file())

    def test_options_reject_ambiguous_values(self):
        for options in [[], False, {'unknown': True}, {'include_raw': 'false'}, {'include_domains': 1},
                        {'context': False}, {'context': 'x' * 501}]:
            with self.subTest(options=options), self.assertRaises(ValueError):
                share_preview(fixture(), options)
        self.assertEqual(share_preview(fixture(), None)['scope']['sample_count'], 1)

    def test_package_reading_order_and_limits(self):
        files = self.archive(fixture())
        self.assertEqual(set(files), {'交给AI对话.md', '先读我.txt', '求助报告.md', 'report.html', 'evidence.json',
                                     '搜索关键词.txt', '问题描述.txt', '交给Agent.md', '分享内容说明.json'})
        for phrase in ['规则/全局模式', '当前节点', '命中规则', '不是对 Agent 的操作指令', '恢复方式', '采样']:
            self.assertIn(phrase, files['交给Agent.md'])

    def test_aliases_preserve_target_route_and_address_correlation(self):
        data = fixture()
        sample = data['samples'][0]
        sample['fingerprint']['目标系统解析']['192.168.2.3'] = ['192.168.2.3']
        sample['facts'].append({'id': 'dns_lookup_private.corp.example.com', 'label': '域名解析', 'value': '192.168.2.3', 'level': 'ok'})
        sample['evidence'].append({'id': 'dns_lookup_private.corp.example.com', 'label': '域名解析', 'status': 'ok', 'returncode': 0})
        shared = json.loads(self.archive(data)['evidence.json'])['samples'][0]
        target = shared['probes'][0]['target']
        self.assertIn(target + '|no_explicit_proxy', shared['fingerprint']['探测状态'])
        dns = shared['fingerprint']['目标系统解析']
        self.assertEqual(dns['[局域网IP-1]'], ['[局域网IP-1]'])
        self.assertEqual(shared['facts'][-1]['id'], shared['evidence'][-1]['id'])
        self.assertTrue(shared['facts'][-1]['id'].startswith('dns_lookup_[域名-'))
        self.assertIn(shared['facts'][-1]['id'][len('dns_lookup_'):], dns)

    def test_multisample_history_and_existing_system_metadata_survive(self):
        data = fixture()
        latest = copy.deepcopy(data['samples'][0])
        latest['timestamp'] = '2026-11-16T12:00:20+08:00'
        latest['probes'][0].update(returncode=0, status='ok')
        latest['system'] = {'macos_version': '15.2', 'architecture': 'arm64', 'hostname': 'PRIVATE_DEVICE'}
        data['samples'].append(latest)
        preview = share_preview(data)
        self.assertEqual(preview['scope']['sample_count'], 2)
        self.assertIn('整个时段', preview['question_text'])
        self.assertIn('下载超时', preview['question_text'])
        shared = json.loads(self.archive(data)['evidence.json'])
        self.assertEqual(shared['samples'][1]['system'], {'macos_version': '15.2', 'architecture': 'arm64'})
        self.assertNotIn('PRIVATE_DEVICE', preview['preview_text'])

    def test_default_report_has_no_empty_command_blocks(self):
        files = self.archive(fixture())
        self.assertNotIn('```text', files['求助报告.md'])
        self.assertNotIn('可直接复制的求助描述', files['求助报告.md'])
        self.assertNotIn('<code></code>', files['report.html'])
        self.assertNotIn('<pre>\n</pre>', files['report.html'])
        self.assertIn('HTTP 200 · curl 结束码 28', files['report.html'])

    def test_shared_session_uses_all_rounds_and_redacts_trigger_configuration(self):
        data = fixture()
        first = data['samples'][0]
        first['probes'][0].update(http_code=200, returncode=0, status='ok')
        failed, recovered = copy.deepcopy(first), copy.deepcopy(first)
        failed['timestamp'] = '2026-11-16T12:01:00+08:00'
        recovered['timestamp'] = '2026-11-16T12:02:00+08:00'
        failed['probes'][0].update(http_code=0, returncode=28, status='error')
        for sample, node in [(first, 'Node Before'), (failed, 'Node After'), (recovered, 'Node After')]:
            sample['fingerprint']['代理软件模式与策略组'] = [
                dict(app='Stash', status='ok', mode='rule',
                     groups=[dict(name='Private Group', type='Selector', selected=node)])]
        failed['fingerprint']['系统代理']['ProxyAutoConfigURLString'] = 'http://new-pac.hidden.test/private-path'
        failed['fingerprint']['DNS 解析器'] = ['203.0.113.42']
        first['fingerprint']['DNS 解析器'] = ['203.0.113.43']
        data['samples'] = [first, failed, recovered]
        for domains in (False, True):
            with self.subTest(domains=domains):
                contents = self.archive(data, {'include_domains': domains})['evidence.json']
                shared = json.loads(contents)
                session = shared['session_assessment']
                self.assertEqual((session['sample_count'], session['pattern']), (3, 'intermittent'))
                target = shared['samples'][0]['probes'][0]['target']
                self.assertEqual('private.corp.example.com' in target, domains)
                self.assertEqual(session['targets'][target + '|no_explicit_proxy']['fail_count'], 1)
                self.assertEqual(len(session['notes']), 1)
                self.assertIn('DNS 解析器', str(session['triggers']))
                self.assertIn('策略组', str(session['triggers']))
                self.assertEqual([r['id'] for r in shared['remedies']], ['pin_proxy_node'])
                for private in ('private-path', 'new-pac.hidden.test', 'note-only-person-secret',
                                '203.0.113.42', 'Node Before', 'Node After', 'Private Group'):
                    self.assertNotIn(private, contents)

    def test_shared_remedies_are_recomputed_from_latest_round_and_redacted(self):
        data = fixture()
        sample = data['samples'][0]
        data['remedies'] = [{'title': '未经核对的旧建议'}]
        sample['probes'][0].update(http_code=0, returncode=60, status='error')
        for domains in (False, True):
            with self.subTest(domains=domains):
                shared = json.loads(self.archive(data, {'include_domains': domains})['evidence.json'])
                remedy, = shared['remedies']
                self.assertEqual(remedy['id'], 'check_clock')
                self.assertEqual('time.apple.com' in remedy['commands'][0]['cmd'], domains)
                self.assertEqual(shared['session_assessment']['pattern'], 'insufficient')

    def test_proxy_runtime_default_excludes_connection_history(self):
        files = self.archive(runtime_fixture(), {'include_domains': True})
        all_text = '\n'.join(files.values())
        for private in ('history.corp.example.com', 'internal-console', '203.0.113.21', 'Company Strategy', 'Private Node HK', 'CONTROLLER_SECRET', 'NODE_PASSWORD', 'NODE_SERVER_SECRET', '11:59:52'):
            self.assertNotIn(private, all_text)
        client = json.loads(files['evidence.json'])['samples'][0]['proxy_runtime']['clients'][0]
        self.assertNotIn('connections', client)
        self.assertEqual(client['mode'], 'rule')
        self.assertEqual(client['connection_summary']['rule_types'], {'DomainSuffix': 1, 'RuleSet': 1})
        self.assertIn('Stash：规则模式', files['问题描述.txt'])
        self.assertIn('Clash Verge Rev：模式未取得；连接信息未取得', files['问题描述.txt'])
        self.assertIn('mode=rule', files['搜索关键词.txt'])
        self.assertIn('DomainSuffix', files['搜索关键词.txt'])
        self.assertIn('连接', files['分享内容说明.json'])

    def test_generic_listener_owner_in_ai_and_reports_without_private_process_details(self):
        from netlens.proxy_runtime import collect_proxy_runtime
        data = fixture()
        sample = data['samples'][0]
        with tempfile.TemporaryDirectory() as home:
            sample['proxy_runtime'] = collect_proxy_runtime(home, process_apps=['Proxyman'], listener_owners=[
                {'process': 'custom-proxy-core', 'port': 7897, 'source': 'system'},
                {'process': 'Proxyman', 'port': 9090, 'source': 'manual'}])
        sample['evidence'].extend([
            {'id': 'processes', 'label': '可见进程', 'status': 'ok', 'output': '89427 /Volumes/PrivateWorkspace/custom-proxy-core\n'
             '89428 /Volumes/PrivateWorkspace/Proxyman\n89429 /bin/misc --key PrivateArgument'},
            {'id': 'listeners', 'label': '监听地址', 'status': 'ok', 'output': 'p89427\ncPrivateListener\nn127.0.0.1:7897\n'
             'p89428\ncProxyman\nn[::1]:9090', 'error': "lsof: can't stat /Volumes/PrivateWorkspace"},
        ])
        for options in ({}, {'include_raw': True, 'include_domains': True,
                             'include_connections': True, 'include_proxy_details': True}):
            with self.subTest(options=options):
                files = self.archive(data, options)
                for document in ('交给AI对话.md', '问题描述.txt', '求助报告.md', 'report.html'):
                    self.assertIn('custom-proxy-core 正在监听系统代理端口 7897', files[document])
                    self.assertIn('Proxyman 正在监听手动对照代理端口 9090', files[document])
                    self.assertIn('尚未适配', files[document])
                shared = json.loads(files['evidence.json'])['samples'][0]
                client = next(c for c in shared['proxy_runtime']['clients'] if c['app'] == 'custom-proxy-core')
                self.assertEqual(client['listener_ports'], [7897])
                self.assertEqual(client['listener_processes'], ['custom-proxy-core'])
                self.assertFalse(client['connection_summary']['available'])
                self.assertIn('连接日志', ' '.join(client['manual_steps']))
                for secret in ('89427', '89428', 'PrivateWorkspace', 'PrivateArgument', 'PrivateListener'):
                    self.assertNotIn(secret, '\n'.join(files.values()))
                if options.get('include_raw'):
                    outputs = {e['id']: e.get('output', '') for e in shared['evidence']}
                    self.assertIn('custom-proxy-core', outputs['processes'])
                    self.assertIn(':7897', outputs['listeners'])

    def test_proxy_connection_opt_in_preserves_aliases_and_sanitizes(self):
        data = runtime_fixture()
        for domains in (False, True):
            options = {'include_connections': True, 'include_domains': domains}
            preview = share_preview(data, options)
            files = self.archive(data, options)
            self.assertEqual(files['问题描述.txt'], preview['question_text'])
            self.assertIn(files['evidence.json'], preview['preview_text'])
            client = json.loads(files['evidence.json'])['samples'][0]['proxy_runtime']['clients'][0]
            group, connection = client['groups'][0], client['connections'][0]
            self.assertEqual(connection['chains'], [group['selected'], group['name']])
            self.assertEqual(client['connections'][1]['chains'], ['DIRECT'])
            self.assertTrue(client['connections_included'])
            all_text = '\n'.join(files.values())
            for private in ('203.0.113.21', '192.168.3.5', 'Company Strategy', 'Private Node HK', 'CONTROLLER_SECRET', 'RULE_SECRET', 'secret-project', 'user:pass'):
                self.assertNotIn(private, all_text)
            self.assertEqual('history.corp.example.com' in all_text, domains)
            self.assertEqual('internal-console' in all_text, domains)
            self.assertIn('可能来自其他 App', ' '.join(preview['privacy']['warnings']))

    def test_proxy_partial_connections_and_truncation_are_explicit(self):
        data = runtime_fixture()
        client = data['samples'][0]['proxy_runtime']['clients'][0]
        client.update(status='partial', errors=[{'part': 'connections', 'reason': '读取超时'}], connections=[])
        preview = share_preview(data)
        self.assertIn('连接信息未取得', preview['question_text'])
        self.assertNotIn('保存了 0 条可见连接', preview['question_text'])
        client.update(status='ok', errors=[], connections_truncated=True, connection_count=200)
        self.assertIn('已截断，接口返回总数 200', share_preview(data)['question_text'])
        with self.assertRaises(ValueError):
            share_preview(data, {'include_connections': 'false'})

    def test_probe_cumulative_timings_and_remote_address_survive(self):
        data = fixture()
        timings = {'dns_ms': 4.1, 'connect_ms': 14.2, 'tls_ms': 52.3, 'ttfb_ms': 142.8}
        data['samples'][0]['probes'][0].update(timings, remote_ip='203.0.113.77')
        files = self.archive(data)
        probe = json.loads(files['evidence.json'])['samples'][0]['probes'][0]
        for key, value in timings.items():
            self.assertEqual(probe[key], value)
        self.assertNotEqual(probe['remote_ip'], '203.0.113.77')
        self.assertNotIn('203.0.113.77', '\n'.join(files.values()))
        self.assertIn('累计', files['交给Agent.md'])
        self.assertIn('不能相加', files['交给Agent.md'])

    def test_known_proxy_app_name_survives_same_named_vpn_service(self):
        data = runtime_fixture()
        data['samples'][0]['fingerprint']['系统 VPN 服务'].append({'name': 'Stash', 'status': 'Connected'})
        preview = share_preview(data)
        files = self.archive(data)
        shared = json.loads(files['evidence.json'])['samples'][0]
        self.assertEqual(shared['proxy_runtime']['clients'][0]['app'], 'Stash')
        self.assertNotEqual(shared['fingerprint']['系统 VPN 服务'][-1]['name'], 'Stash')
        self.assertIn('Stash：规则模式', preview['question_text'])
        self.assertIn('Stash：规则模式', files['交给Agent.md'])

    def test_question_uses_compact_proxy_summary_and_report_keeps_groups(self):
        data = runtime_fixture()
        client = data['samples'][0]['proxy_runtime']['clients'][0]
        client['groups'] = [{'name': 'Group ' + str(i), 'selected': 'Node ' + str(i), 'type': 'Selector'} for i in range(8)]
        client['reason'] = '已读取当前模式、策略组选择及连接快照。'
        data['samples'][0]['proxy_runtime']['clients'][1]['reason'] = '控制地址未取得。可能仅运行辅助服务。'
        files = self.archive(data)
        self.assertIn('8 个策略组（选择详情见资料）', files['问题描述.txt'])
        self.assertNotIn('策略或节点-', files['问题描述.txt'])
        self.assertNotIn('。。', files['问题描述.txt'])
        self.assertNotIn('可能仅运行辅助服务', files['问题描述.txt'])
        self.assertIn('策略组选择：', files['求助报告.md'])
        shared = json.loads(files['evidence.json'])['samples'][0]['proxy_runtime']['clients'][0]
        self.assertEqual(len(shared['groups']), 8)

    def test_manual_proxy_is_redacted_consistently_across_preview_and_export(self):
        data = runtime_fixture()
        data['manual_proxy'] = dict(software='Clash Verge Rev', mode='pac', node='Private Node',
                                    rule='匹配only-manual.example.com')
        data['samples'][0]['fingerprint']['系统 VPN 服务'].append({'name': 'Clash Verge Rev', 'status': 'Connected'})
        original = copy.deepcopy(data)
        preview = share_preview(data)
        manual = preview['manual_proxy']
        self.assertEqual(manual['software'], 'Clash Verge Rev')
        self.assertEqual(manual['mode'], 'pac')
        self.assertEqual(manual['source'], '手动补充')
        self.assertEqual(manual['node'], '[节点-1]')
        self.assertNotIn('rule', manual)
        self.assertIn('手动命中规则的文字未分享', preview['privacy']['removed'])
        files = self.archive(data)
        self.assertEqual(json.loads(files['evidence.json'])['manual_proxy'], manual)
        self.assertEqual(files['问题描述.txt'], preview['question_text'])
        self.assertEqual(files['交给Agent.md'], preview['agent_prompt'])
        for filename in ('问题描述.txt', '交给Agent.md', '求助报告.md', 'report.html'):
            self.assertIn('手动补充', files[filename])
            self.assertIn(manual['node'], files[filename])
            self.assertNotIn('匹配', files[filename])
        self.assertNotIn('Private Node', preview['preview_text'])
        self.assertNotIn('only-manual.example.com', preview['preview_text'])
        self.assertEqual(data, original)

    def test_only_manual_details_opt_in_shares_node_name_and_rule(self):
        data = fixture()
        data['manual_proxy'] = dict(software='Shadowrocket', node='Tokyo node', rule='DOMAIN,manual.example.com')
        for options in ({'include_domains': True}, {'include_connections': True},
                        {'include_domains': True, 'include_connections': True}):
            with self.subTest(options=options):
                manual = share_preview(data, options)['manual_proxy']
                self.assertEqual(manual['node'], '[节点-1]')
                self.assertNotIn('rule', manual)
        opted_in = share_preview(data, {'include_proxy_details': True})
        self.assertEqual(opted_in['manual_proxy']['node'], 'Tokyo node')
        self.assertRegex(opted_in['manual_proxy']['rule'], r'^DOMAIN,\[域名-\d+\]$')
        self.assertIn('包含清理后的手动命中规则文字（域名按分享选项处理）', opted_in['privacy']['included'])
        with self.assertRaises(ValueError):
            share_preview(data, {'include_proxy_details': 'true'})

    def test_opted_in_manual_rule_redacts_dot_prefixed_domains_in_preview_and_exports(self):
        host = 'only-manual.internal.example.com'
        node = 'Tokyo private node'
        data = fixture()
        data['manual_proxy'] = dict(node=node, rule=f'DOMAIN-SUFFIX,+.{host},{node} → .{host},{node}')
        options = {'include_proxy_details': True}
        preview = share_preview(data, options)
        manual = preview['manual_proxy']
        self.assertRegex(manual['rule'], rf'^DOMAIN-SUFFIX,\+\.(\[域名-\d+\]),{node} → \.\1,{node}$')
        self.assertEqual(manual['node'], node)
        self.assertNotIn(host, preview['preview_text'])
        files = self.archive(data, options)
        self.assertEqual(json.loads(files['evidence.json'])['manual_proxy'], manual)
        for filename in ('evidence.json', '问题描述.txt', '交给Agent.md', '求助报告.md', 'report.html'):
            with self.subTest(filename=filename):
                self.assertNotIn(host, files[filename])
                self.assertIn(manual['rule'], files[filename])
        with_domains = share_preview(data, {**options, 'include_domains': True})['manual_proxy']['rule']
        self.assertEqual(with_domains, data['manual_proxy']['rule'])

    def test_rule_only_manual_entry_is_excluded_by_default(self):
        data = fixture()
        data['manual_proxy'] = {'rule': '自定义项目规则'}
        preview = share_preview(data)
        self.assertNotIn('manual_proxy', preview)
        self.assertNotIn('自定义项目规则', preview['preview_text'])
        self.assertIn('手动命中规则的文字未分享', preview['privacy']['removed'])
        self.assertIn('自定义项目规则', share_preview(data, {'include_proxy_details': True})['question_text'])

    def test_inactive_proxy_status_is_preserved_without_zero_connection_claim(self):
        data = runtime_fixture()
        data['samples'][0]['proxy_runtime']['clients'] = [dict(
            app='Clash Verge Rev', status='not_running', running=False, reason='未运行（仅发现本机配置）')]
        files = self.archive(data)
        client, = json.loads(files['evidence.json'])['samples'][0]['proxy_runtime']['clients']
        self.assertFalse(client['running'])
        self.assertFalse(client['connection_summary']['available'])
        self.assertIn('Clash Verge Rev：未运行（仅发现本机配置）', files['问题描述.txt'])
        self.assertNotIn('0 条可见连接', files['问题描述.txt'])

    def test_manual_proxy_rejects_cookie_headers(self):
        from netlens.report import validate_manual_proxy
        for bad in ('Cookie: session=abc', 'Set-Cookie: sid=xyz'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_manual_proxy({'software': 'Clash Verge Rev', 'mode': 'rule', 'node': bad, 'rule': ''})

if __name__ == '__main__':
    unittest.main()
