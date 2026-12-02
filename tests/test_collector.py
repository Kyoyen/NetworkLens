import os
import json
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from netlens.collector import (clean_text, validate_targets, validate_proxy, parse_proxy, detect_local_proxies,
                               parse_route, parse_dns_lookup, parse_vpn_services, proxy_from_system, classify_probe, run_command, probe, collect)


class CollectorTests(unittest.TestCase):
    def test_target_validation(self):
        self.assertEqual(validate_targets(['https://example.com']), ['https://example.com/'])
        self.assertEqual(validate_targets(['https://example.com/a']), ['https://example.com/a'])
        for value in ['file:///etc/passwd', 'https://user:pass@example.com/', 'https://example.com/?token=x', 'https://example.com/#x', 'https://example.com:99999', 'http://[bad', 'https://a b.com', 'https://-bad.com\n']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_targets([value])
        with self.assertRaises(ValueError):
            validate_targets([])
        targets = [f'https://site{i}.example/' for i in range(6)]
        self.assertEqual(validate_targets(targets), targets)
        with self.assertRaises(ValueError):
            validate_targets(targets + ['https://another.example/'])
        self.assertEqual(validate_targets(), ['https://www.baidu.com/', 'https://www.apple.com/',
                                             'https://github.com/', 'https://www.google.com/', 'https://chatgpt.com/'])

    def test_proxy_detection_separates_configured_proxies_and_local_listeners(self):
        config = 'HTTPEnable : 1\nHTTPProxy : 127.0.0.1\nHTTPPort : 7897\n'
        sockets = '127.0.0.1:7897\n127.0.0.1:7890\n[::1]:7891\n*:1080\n10.1.2.3:6152\n127.0.0.1:9999'
        with patch('netlens.collector.run_command', side_effect=[
            dict(status='ok', output=config), dict(status='ok', output=sockets)
        ]) as command:
            detected = detect_local_proxies()
        self.assertEqual(detected['system_status'], 'ok')
        self.assertEqual(detected['system'], ['http://127.0.0.1:7897'])
        self.assertEqual(detected['listeners'], ['http://127.0.0.1:7890', 'socks5h://[::1]:7891', 'socks5h://localhost:1080'])
        self.assertEqual([call.args[0][2] for call in command.call_args_list],
                         [['/usr/sbin/scutil', '--proxy'], ['/usr/sbin/netstat', '-anv', '-p', 'tcp']])

    def test_detection_distinguishes_empty_unsupported_and_unreadable_system_config(self):
        for value, status, expected in [
            ('', 'ok', 'ok'),
            ('ProxyAutoConfigEnable : 1', 'ok', 'unsupported'),
            ('HTTPEnable : 1\nHTTPProxy : remote.example\nHTTPPort : 1080', 'ok', 'unsupported'),
            ('HTTPSProxy : 127.0.0.1', 'unknown', 'unknown')
        ]:
            with self.subTest(expected=expected), patch('netlens.collector.run_command', side_effect=[
                dict(status=status, output=value), dict(status='unknown', output='')
            ]):
                self.assertEqual(detect_local_proxies(), dict(system=[], listeners=[], system_status=expected))

    def test_collect_six_targets_auto_follows_only_current_system_configuration(self):
        targets = [f'https://site{i}.example/' for i in range(6)]
        for port in (None, 7897, 6152):
            with self.subTest(port=port):
                def fake_command(args, *, stdout, **kwargs):
                    if args == ['/usr/sbin/scutil', '--proxy'] and port is not None:
                        stdout.write(f'HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : {port}\n'.encode())
                    elif args == ['/usr/sbin/netstat', '-anv', '-p', 'tcp']:
                        stdout.write(b'tcp4 0 0 127.0.0.1.7890 *.* LISTEN\n')
                    elif args[0] == '/usr/bin/curl':
                        stdout.write(b'200\t0.1')
                    return subprocess.CompletedProcess(args, 0)

                with patch('netlens.collector.subprocess.run', side_effect=fake_command), \
                     patch('netlens.proxy_runtime.collect_proxy_runtime', return_value={'clients': []}):
                    data = collect(targets)
                direct = [p['target'] for p in data['probes'] if p['route'] == 'no_explicit_proxy']
                explicit = [(p['target'], p['proxy_address']) for p in data['probes'] if p['route'] == 'explicit_proxy']
                self.assertEqual(direct, targets)
                self.assertEqual(explicit, [(t, f'http://127.0.0.1:{port}') for t in targets] if port else [])

    def test_proxy_validation(self):
        for good in ['http://127.0.0.1:7890', 'socks5h://localhost:7891', 'http://[::1]:8888']:
            self.assertEqual(validate_proxy(good), good)
        for bad in ['http://10.0.0.1:7890', 'http://localhost:99999', 'http://[bad', 'http://localhost', 'http://user:secret@127.0.0.1:80', 'https://127.0.0.1:80', 'http://127.0.0.1:80/?a=b', 'socks5://127.0.0.1:80']:
            with self.subTest(value=bad), self.assertRaises(ValueError):
                validate_proxy(bad)

    def test_system_proxy_parsing(self):
        fields = parse_proxy('<dictionary> {\n HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 7890\n HTTPSEnable : 1\n HTTPSProxy : remote.example\n HTTPSPort : 8080\n}')
        self.assertEqual(proxy_from_system(fields), (['http://127.0.0.1:7890'], ['HTTPS']))
        self.assertEqual(parse_route('  gateway: 10.0.0.1\n interface: utun9\n'), {'gateway': '10.0.0.1', 'interface': 'utun9'})

    def test_system_dns_parsing(self):
        self.assertEqual(parse_dns_lookup('name: example.com\nip_address: 198.18.0.10\nipv6_address: 2001:db8::1\nip_address: 198.18.0.10\nip_address: broken\n'), ['198.18.0.10', '2001:db8::1'])
        self.assertEqual(parse_dns_lookup(''), [])

    def test_vpn_service_states(self):
        text = '* (Disconnected) abc VPN (a.b.c) "Shadowrocket" [VPN:a.b.c]\n* (Connected) def VPN (ws.stash.app) "Stash" [VPN:ws.stash.app]\n'
        self.assertEqual(parse_vpn_services(text), [{'name': 'Shadowrocket', 'status': 'Disconnected'}, {'name': 'Stash', 'status': 'Connected'}])
        self.assertEqual(parse_vpn_services('Available network connection services in the current set (*=enabled):'), [])

    def test_http_response_is_not_transport_failure(self):
        for status in [401, 403, 429, 503]:
            level, detail = classify_probe(0, status)
            self.assertEqual(level, 'warn')
            self.assertIn('HTTP', detail)
        self.assertEqual(classify_probe(0, 200)[0], 'ok')
        self.assertEqual(classify_probe(28, 0)[0], 'error')
        self.assertEqual(classify_probe(28, 200)[0], 'warn')
        self.assertIn('6 秒', classify_probe(28, 200)[1])
        self.assertIn('下载上限', classify_probe(63, 200)[1])
        self.assertIn('没有访问新网址', classify_probe(0, 302)[1])
        self.assertEqual(classify_probe(None, 0)[0], 'unknown')

    def test_timeout_preserves_partial_output(self):
        start = time.monotonic()
        result = run_command(('test', 'timeout', [sys.executable, '-c', 'import time; print("partial",flush=True); time.sleep(10)']), timeout=0.15)
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(result['status'], 'unknown')
        self.assertIn('partial', result['output'])
        self.assertIn('已停止', result['error'])

    def test_output_is_bounded_and_secrets_removed(self):
        result = run_command(('test', 'output', [sys.executable, '-c', 'print("x"*50000)']))
        self.assertLess(len(result['output']), 24500)
        self.assertIn('仅保留', result['output'])
        text = clean_text('http://u:password@localhost:80 https://x.com/path?token=foo\nAuthorization: Bearer abc\nCookie: hello\n')
        for secret in ['password@', 'token=foo', 'Bearer abc', 'Cookie: hello']:
            self.assertNotIn(secret, text)

    def test_process_filter_precedes_output_truncation(self):
        script = 'print("123 /Applications/Stash.app/Contents/MacOS/Stash"); print("999 /usr/bin/ordinary_process\\n"*2000)'
        result = run_command(('processes', 'processes', [sys.executable, '-c', script]))
        self.assertIn('/Applications/Stash.app/Contents/MacOS/Stash', result['output'])
        self.assertNotIn('ordinary_process', result['output'])
        self.assertEqual(result['status'], 'ok')
        self.assertLess(len(result['output']), 200)

    def test_process_filter_ignores_appex_and_keeps_clash_core_and_system_extension(self):
        proxifier = 'com.initex.proxifier.v3.macos.ProxifierExtension'
        paths = ['11 /Applications/Stash.app/PlugIns/StashWidgetExtension.appex/StashWidgetExtension',
                 '12 /Applications/Stash.app/PlugIns/StashIntents.appex/StashIntents',
                 '13 /opt/cores/verge-mihomo', '14 /Applications/Clash Verge.app/Contents/MacOS/clash-verge',
                 f'15 /Library/SystemExtensions/test/{proxifier}.systemextension/Contents/MacOS/{proxifier}']
        result = run_command(('processes', '进程', [sys.executable, '-c', 'print(' + repr('\n'.join(paths)) + ')']))
        self.assertEqual(result['output'].splitlines(), paths[2:])
        self.assertEqual(result['_system_extension_apps'], {'Proxifier'})

    def test_collect_merges_listeners_without_recording_active_connections(self):
        tcp_table = ('tcp4 0 0 127.0.0.1.7897 *.* LISTEN 0 0 verge-mihomo:3366\n'
                     'tcp6 0 0 [::1].7897 *.* LISTEN\n'
                     'tcp6 0 0 ::1.7897 *.* LISTEN\n'
                     'tcp46 0 0 *.7897 *.* LISTEN\n'
                     'udp4 0 0 *.5555 *.* LISTEN\n'
                     + 'tcp4 0 0 192.0.2.1.8888 203.0.113.1.443 ESTABLISHED\n' * 600)

        def fake_command(args, *, stdout, **kwargs):
            if args == ['/usr/sbin/netstat', '-anv', '-p', 'tcp']:
                stdout.write(tcp_table.encode())
            elif args[0] == '/usr/sbin/lsof':
                stdout.write(b'p100\ncother\nn*:7897\nn127.0.0.1:9000\n')
            elif args[0] == '/usr/bin/curl':
                stdout.write(b'200\t0.1')
            return subprocess.CompletedProcess(args, 0)

        with patch('netlens.collector.subprocess.run', side_effect=fake_command), \
             patch('netlens.proxy_runtime.collect_proxy_runtime', return_value={'clients': []}):
            data = collect(['https://example.test/'])
        self.assertEqual(data['fingerprint']['TCP 监听地址'],
                         sorted(['127.0.0.1:7897', '[::1]:7897', '*:7897', '127.0.0.1:9000']))
        fact = next(f for f in data['facts'] if f['id'] == 'listeners')
        self.assertEqual((fact['value'], fact['level']), ('4 个地址 / 端口', 'ok'))
        output = next(e['output'] for e in data['evidence'] if e['id'] == 'netstat_listeners')
        self.assertEqual(set(output.splitlines()), {'127.0.0.1:7897', '[::1]:7897', '*:7897'})

    def test_partial_netstat_with_zero_exit_status_keeps_positive_evidence_only(self):
        script = ('import sys; print("tcp4 0 0 *.9000 *.* LISTEN"); '
                  'print("netstat: sysctl: Operation not permitted", file=sys.stderr)')
        result = run_command(('netstat_listeners', '系统监听', [sys.executable, '-c', script]))
        self.assertEqual((result['status'], result['output']), ('unknown', '*:9000'))

    def test_collect_matches_configured_sockets_to_their_actual_processes(self):
        ps = ('2101 /Volumes/PrivateFolder/Proxyman.app/Contents/MacOS/Proxyman\n'
              '2102 /Volumes/PrivateFolder/Clash Party.app/Contents/MacOS/mihomo\n'
              '2103 /Applications/Clash Party.app/Contents/MacOS/clash-party\n'
              '2104 /Applications/Stash.app/PlugIns/Stash.appex/Stash\n')
        tcp = ('tcp4 0 0 127.0.0.1.7897 *.* LISTEN 0 0 custom-proxy-core:3201\n'
               'tcp6 0 0 *.7897 *.* LISTEN 0 0 ipv6-only:3202\n'
               'tcp4 0 0 127.0.0.2.7897 *.* LISTEN 0 0 other-loopback:3203\n'
               'tcp4 0 0 10.0.0.1.7897 *.* LISTEN 0 0 lan-only:3204\n'
               'tcp6 0 0 [::1].9999 *.* LISTEN 0 0 mihomo:2102\n'
               'tcp6 0 0 [::1].9999 *.* LISTEN 0 0 Stash:2104\n'
               'tcp6 0 0 [::1].9999 [::1].8383 ESTABLISHED 0 0 outgoing:3205\n')
        def fake_command(args, *, stdout, **kwargs):
            output = {'/bin/ps': ps, '/usr/sbin/lsof': 'p2102\ncmihomo\ntIPv6\nn[::1]:9999\n',
                      '/usr/bin/curl': '200\t0.1'}.get(args[0], '')
            if args[-1] == '--proxy':
                output = 'HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 7897\n'
            if args == ['/usr/sbin/netstat', '-anv', '-p', 'tcp']:
                output = tcp
            stdout.write(output.encode())
            return subprocess.CompletedProcess(args, 0)

        with patch('netlens.collector.subprocess.run', side_effect=fake_command), \
             patch('netlens.proxy_runtime.Path.is_file', return_value=False):
            sample = collect(['https://example.test/'], extra_proxy='http://[::1]:9999')
        clients = {entry['app']: entry for entry in sample['proxy_runtime']['clients']}
        self.assertEqual(set(clients), {'Proxyman', 'custom-proxy-core', 'Clash Party'})
        self.assertEqual(clients['Clash Party']['listener_processes'], ['mihomo'])
        self.assertEqual(clients['Clash Party']['listener_ports'], [9999])
        self.assertIn('手动对照代理端口 9999', clients['Clash Party']['reason'])
        self.assertIn('系统代理端口 7897', clients['custom-proxy-core']['reason'])
        self.assertEqual(clients['custom-proxy-core']['status'], 'unsupported')
        self.assertNotIn('listener_ports', clients['Proxyman'])
        self.assertEqual(set(sample['fingerprint']['可见代理进程']), set(clients))
        data = json.dumps(sample, ensure_ascii=False)
        for private in ('PrivateFolder', '.appex/', '3201', '2102', 'ipv6-only', 'other-loopback',
                        'lan-only', 'outgoing', '_process_index', '_owners'):
            self.assertNotIn(private, data)

    def test_legacy_netstat_pid_and_lsof_families_resolve_without_guessing(self):
        from netlens.collector import _netstat_listeners, _lsof_listeners, _proxy_listener_owners
        output = (b'Proto Recv-Q Send-Q Local Address Foreign Address (state) rhiwat shiwat pid epid\n'
                  b'tcp6 0 0 *.9001 *.* LISTEN 100 200 321 999\n'
                  b'tcp46 0 0 *.9000 *.* LISTEN 100 200 333 888\n'
                  b'tcp4 0 0 *.9010 *.* LISTEN 321 200\n')
        _, complete, records = _netstat_listeners(output.splitlines())
        self.assertTrue(complete)
        sockets = _lsof_listeners('p444\nccustom-core\ntIPv4\nn*:9000\n')
        processes = {'321': ('legacy-core', None), '333': ('dual-stack', None)}
        owners = _proxy_listener_owners([*records, *sockets], processes,
                                         ['http://[::1]:9001', 'http://127.0.0.1:9000',
                                          'http://127.0.0.1:9010'], 'http://[::1]:9000')
        self.assertEqual({(o['process'], o['port'], o['source']) for o in owners},
                         {('legacy-core', 9001, 'system'), ('custom-core', 9000, 'system'),
                          ('dual-stack', 9000, 'system'), ('dual-stack', 9000, 'manual')})

    def test_netstat_uses_owner_column_and_lsof_discards_incomplete_process_records(self):
        from netlens.collector import _lsof_listeners, _netstat_listeners
        for label in ('process:pid', 'process', 'pid'):
            text = (f'Proto Recv-Q Send-Q Local Address Foreign Address (state) {label} effective:pid\n'
                    'tcp4 0 0 *.8080 *.* LISTEN - delegated:123\n'
                    'tcp4 0 0 *.8081 *.* LISTEN Quantumult X:432 delegated:123\n')
            _, _, owners = _netstat_listeners(text.encode().splitlines())
            self.assertEqual(owners, {('*:8081', 'tcp4', 'Quantumult X', '432')})
        old = (b'Proto Recv-Q Send-Q Local Address Foreign Address (state) pid effective:pid\n'
               b'tcp4 0 0 *.8080 *.* LISTEN 222 delegated:123\n')
        self.assertEqual(_netstat_listeners(old.splitlines())[2], {('*:8080', 'tcp4', '', '222')})
        self.assertEqual(list(_lsof_listeners('cother-program\ntIPv4\nn*:8080\np222\ncactual\nn*:8888')),
                         [('*:8080', 'tcp4', '', ''), ('*:8888', '', 'actual', '222')])

    def test_manual_proxy_mismatch_is_visible_in_sample_and_ai_report(self):
        from netlens.report import share_preview
        system = 'http://127.0.0.1:7897'
        manual = 'http://127.0.0.1:7890'
        for system_enabled, extra, expected in [(True, manual, True), (True, system, False),
                                                (True, '', False), (False, manual, False)]:
            with self.subTest(system_enabled=system_enabled, extra=extra):
                def fake_command(args, *, stdout, **kwargs):
                    if args[-1] == '--proxy' and system_enabled:
                        stdout.write(b'HTTPSEnable : 1\nHTTPSProxy : 127.0.0.1\nHTTPSPort : 7897\n')
                    elif args[0] == '/usr/bin/curl':
                        stdout.write(b'200\t0.1')
                    return subprocess.CompletedProcess(args, 0)

                with patch('netlens.collector.subprocess.run', side_effect=fake_command), \
                     patch('netlens.proxy_runtime.collect_proxy_runtime', return_value={'clients': []}):
                    data = collect(['https://private.example/'], extra_proxy=extra)
                findings = [f for f in data['findings'] if '手动对照代理' in f['title']]
                self.assertEqual(len(findings), int(expected))
                tested, = [p for p in data['probes'] if p['route'] == 'explicit_proxy']
                self.assertEqual(tested['proxy_address'], extra or system)
                if expected:
                    self.assertIn(manual, findings[0]['evidence'])
                    self.assertIn(system, findings[0]['evidence'])
                    self.assertIn('清空「对照代理」', findings[0]['next_step'])
                text = share_preview({'samples': [data]})['ai_chat_text']
                self.assertEqual('手动对照代理（与当前系统代理不同）' in text, expected)
                self.assertNotIn('private.example', text)

    def test_incomplete_interface_and_route_outputs_are_unknown(self):
        for key in ['interfaces', 'routes']:
            with self.subTest(key=key):
                result = run_command((key, key, [sys.executable, '-c', 'print("x"*30000)']))
                self.assertEqual(result['status'], 'unknown')
                self.assertIn('结果不完整', result['output'])

    def test_curl_ignores_config_and_proxy_env(self):
        captured = {}
        def fake_run(item, timeout, env):
            captured.update(args=item[2], env=env)
            return {'id': item[0], 'output': '403\t0.2\t0.01\t0.03\t0.1\t1.2.3.4\t0.15', 'error': '', 'returncode': 0}
        with patch('netlens.collector.run_command', fake_run), patch.dict(os.environ, {'HTTPS_PROXY': 'http://secret:password@host:80'}):
            result, _ = probe('https://example.com/')
        self.assertEqual(captured['args'][1], '--disable')
        self.assertEqual(captured['args'][captured['args'].index('--noproxy') + 1], '*')
        self.assertNotIn('HTTPS_PROXY', captured['env'])
        self.assertEqual(result['status'], 'warn')
        self.assertEqual(result['latency_ms'], 200)
        self.assertEqual(result['remote_ip'], '1.2.3.4')
        self.assertEqual(result['ttfb_ms'], 150)
        self.assertEqual(result['returncode'], 0)
        self.assertTrue(result['transfer_complete'])
        self.assertFalse(result['limits']['follow_redirects'])

    def test_collect_keeps_unknowns_and_tunnel_explanation(self):
        def fake_run(item, **kwargs):
            output = {'proxy': '<dictionary> {\n FTPPassive : 1\n}', 'route4': ' interface: utun9\n', 'interfaces': 'utun9: flags=1\n', 'dns': 'nameserver[0] : 198.18.0.2', 'vpn': '* (Connected) abc VPN (ws.stash.app) \"Stash\" [VPN:ws.stash.app]', 'dns_lookup_example.com': 'ip_address: 198.18.0.10'}.get(item[0], '')
            return {'id': item[0], 'label': item[1], 'command': ' '.join(item[2]), 'status': 'unknown' if item[0] == 'route6' else 'ok', 'output': output, 'error': '', 'duration_ms': 1, 'returncode': 0}
        def fake_probe(target, proxy, route):
            return {'target': target, 'route': route, 'label': route, 'status': 'ok', 'http_code': 200, 'latency_ms': 10, 'detail': 'ok'}, {'id': 'probe_' + route, 'label': 'probe', 'command': 'curl', 'status': 'ok', 'output': '', 'error': '', 'duration_ms': 10}
        with patch('netlens.collector.run_command', fake_run), patch('netlens.collector.probe', fake_probe):
            data = collect(['https://example.com/'])
        self.assertEqual(data['summary']['level'], 'ok')
        vpn = next(f for f in data['facts'] if f['id'] == 'vpn_services')
        self.assertIn('Stash · 已连接', vpn['value'])
        lookup = next(f for f in data['facts'] if f['id'] == 'dns_lookup_example.com')
        self.assertEqual(lookup['value'], '198.18.0.10')
        self.assertIn('再比较其他网站', lookup['explanation'])
        self.assertEqual(data['fingerprint']['IPv4 默认路由']['interface'], 'utun9')
        tunnel = next(f for f in data['facts'] if f['id'] == 'tunnel')
        self.assertIn('连接日志', tunnel['explanation'])
        self.assertTrue(any('隧道' in f['title'] for f in data['findings']))


if __name__ == '__main__':
    unittest.main()
