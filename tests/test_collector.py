import os
import sys
import time
import unittest
from unittest.mock import patch
from netlens.collector import (clean_text, validate_targets, validate_proxy, parse_proxy,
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
        with self.assertRaises(ValueError):
            validate_targets(['https://x.com'] * 4)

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
