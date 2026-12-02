import os
import plistlib
import socket
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch
from netlens.proxy_runtime import (collect_proxy_runtime, loopback_endpoint, scalar,
                                   process_executable, snapshot, unix_endpoint, unix_request, verify_owner)

class ProxyRuntimeTests(unittest.TestCase):
 def test_selective_snapshot(self):
  replies={'/configs':{'mode':'rule','secret':'PRIVATE'},'/proxies':{'proxies':{'group':{'type':'Selector','now':'node','server':'PRIVATE'},'node':{'type':'ss','password':'PRIVATE'}}},'/connections':{'connections':[{'metadata':{'host':'example.com','sourceIP':'PRIVATE','destinationIP':'1.2.3.4'},'rule':'Domain','rulePayload':'example.com','chains':['node','group'],'request':'PRIVATE'}]}}
  calls=[]
  def fetch(endpoint,secret,path): calls.append(path);return replies[path]
  result=snapshot('Stash','http://127.0.0.1:9090','SECRET',fetch)
  self.assertEqual(result['mode'],'rule'); self.assertEqual(result['groups'][0]['selected'],'node');self.assertEqual(result['connections'][0]['chains'],['node','group'])
  self.assertNotIn('PRIVATE',str(result));self.assertNotIn('SECRET',str(result));self.assertEqual(set(calls),set(replies))
 def test_partial_and_auth_errors(self):
  def fetch(e,s,p):
   if p=='/configs':return {'mode':'direct'}
   raise urllib.error.HTTPError(e,401,'secret should not leak',None,None)
  r=snapshot('Stash','http://localhost:9090','SECRET',fetch)
  self.assertEqual(r['status'],'partial');self.assertIn('认证',r['errors'][0]['reason']);self.assertNotIn('secret should not leak',str(r))
 def test_only_loopback(self):
  for bad in ['evil.com:9090','http://user:pass@127.0.0.1:9090','https://127.0.0.1:9090','127.0.0.1:9090/evil','0.0.0.0:9090']:
   with self.assertRaises(ValueError):loopback_endpoint(bad)
  self.assertEqual(loopback_endpoint('127.0.0.1:9090'),('http://127.0.0.1:9090',))
  self.assertEqual(loopback_endpoint('[0:0:0:0:0:0:0:1]:9090'),('http://[::1]:9090',))
  self.assertEqual(loopback_endpoint('localhost:9090'),('http://127.0.0.1:9090','http://[::1]:9090'))
 def test_limits(self):
  def fetch(e,s,p):return {'mode':'global','connections':[{}]*150,'proxies':{}}
  r=snapshot('Stash','http://127.0.0.1:9090','',fetch)
  self.assertEqual(len(r['connections']),128);self.assertTrue(r['connections_truncated'])
 def test_scalar(self):self.assertEqual(scalar('"abc"'),'abc');self.assertEqual(scalar("'abc'"),'abc')

class FormatTests(unittest.TestCase):
 def test_missing_required_fields_is_partial(self):
  r=snapshot('Stash','http://127.0.0.1:9090','',lambda *args: {'mode':'rule'})
  self.assertEqual(r['status'],'partial')
  self.assertEqual({e['part'] for e in r['errors']},{'proxies','connections'})


class LocalControllerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.clash = self.home / 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev'
        self.clash.mkdir(parents=True)

    def write_config(self, name, endpoint):
        (self.clash / name).write_text(
            f'external-controller: {endpoint}\nsecret: {name}-private\n', encoding='utf-8')

    @patch('netlens.proxy_runtime.verify_owner')
    @patch('netlens.proxy_runtime.snapshot', return_value={'running': True, 'status': 'ok'})
    @patch('netlens.proxy_runtime.process_output', return_value='/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo')
    def test_config_priority_and_legacy_fallback(self, processes, snapshot_call, verify):
        self.write_config('clash-verge.yaml', '127.0.0.1:9001')
        self.write_config('config.yaml', '127.0.0.1:9002')
        collect_proxy_runtime(self.home)
        verify.assert_called_once_with('http://127.0.0.1:9002', 'Clash Verge Rev')
        snapshot_call.assert_called_once_with('Clash Verge Rev', 'http://127.0.0.1:9002', 'config.yaml-private')
        (self.clash / 'config.yaml').write_text('mode: rule\n', encoding='utf-8')
        collect_proxy_runtime(self.home)
        snapshot_call.assert_called_with('Clash Verge Rev', 'http://127.0.0.1:9001', 'clash-verge.yaml-private')

    @patch('netlens.proxy_runtime.verify_owner')
    @patch('netlens.proxy_runtime.snapshot')
    @patch('netlens.proxy_runtime.process_output', return_value='/usr/libexec/other')
    def test_leftover_configs_do_not_attempt_controller_access(self, processes, snapshot_call, verify):
        self.write_config('config.yaml', '127.0.0.1:9002')
        stash = self.home / 'Library/Group Containers/group.ws.stash.app/Library/Preferences/group.ws.stash.app.plist'
        stash.parent.mkdir(parents=True)
        stash.write_bytes(plistlib.dumps({'stash-device-secret': 'private'}))
        clients = collect_proxy_runtime(self.home)['clients']
        self.assertEqual([c['app'] for c in clients], ['Stash', 'Clash Verge Rev'])
        self.assertTrue(all(c['running'] is False and c['status'] == 'not_running' for c in clients))
        self.assertTrue(all(c['reason'] == '未运行（仅发现本机配置）' for c in clients))
        self.assertNotIn('private', str(clients))
        snapshot_call.assert_not_called()
        verify.assert_not_called()

    @patch('netlens.proxy_runtime.process_output', return_value='')
    def test_unavailable_process_list_does_not_claim_proxy_is_stopped(self, processes):
        self.write_config('config.yaml', '127.0.0.1:9002')
        client, = collect_proxy_runtime(self.home)['clients']
        self.assertFalse(client['running'])
        self.assertEqual(client['status'], 'unknown')
        self.assertIn('无法读取进程列表', client['reason'])
        self.assertIn('无法确认运行状态', client['reason'])

    @patch('netlens.proxy_runtime.verify_owner')
    @patch('netlens.proxy_runtime.snapshot', return_value={'status': 'ok'})
    @patch('netlens.proxy_runtime.process_output')
    def test_stash_runtime_distinguishes_tunnel_and_app_from_extensions(self, processes, snapshot_call, verify):
        stash = self.home / 'Library/Group Containers/group.ws.stash.app/Library/Preferences/group.ws.stash.app.plist'
        stash.parent.mkdir(parents=True)
        stash.write_bytes(plistlib.dumps({'stash-device-secret': 'synthetic-secret'}))
        processes.return_value = '\n'.join([
            '/Applications/Stash.app/Contents/PlugIns/StashWidgetExtension.appex/Contents/MacOS/StashWidgetExtension',
            '/Applications/Stash.app/Contents/PlugIns/StashIntents.appex/Contents/MacOS/StashIntents',
        ])
        client, = collect_proxy_runtime(self.home)['clients']
        self.assertEqual(client['status'], 'not_running')
        verify.assert_not_called()
        snapshot_call.assert_not_called()
        for process in ('stashtunnel', '/Applications/Stash.app/Contents/MacOS/Stash'):
            with self.subTest(process=process):
                processes.return_value = process
                client, = collect_proxy_runtime(self.home)['clients']
                self.assertEqual(client['status'], 'ok')
        self.assertEqual(verify.call_count, 2)
        snapshot_call.assert_called_with('Stash', 'http://127.0.0.1:9090', 'synthetic-secret')

    @patch('netlens.proxy_runtime.verify_owner')
    @patch('netlens.proxy_runtime.process_output', return_value='verge-mihomo')
    def test_clash_http_snapshot_retries_legacy_config_after_401(self, processes, verify):
        self.write_config('config.yaml', '127.0.0.1:9002')
        self.write_config('clash-verge.yaml', '127.0.0.1:9001')
        replies = {'/configs': {'mode': 'rule'}, '/proxies': {'proxies': {}}, '/connections': {'connections': []}}

        def fetch(endpoint, secret, path):
            if endpoint.endswith(':9002'):
                raise urllib.error.HTTPError(endpoint + path, 401, 'Unauthorized', None, None)
            return replies[path]

        with patch('netlens.proxy_runtime.snapshot', side_effect=lambda app, endpoint, secret:
                   snapshot(app, endpoint, secret, fetch)) as snapshot_call:
            client, = collect_proxy_runtime(self.home)['clients']
        self.assertEqual(client['status'], 'ok')
        self.assertEqual(client['mode'], 'rule')
        self.assertEqual([args[0] for args, _ in verify.call_args_list],
                         ['http://127.0.0.1:9002', 'http://127.0.0.1:9001'])
        self.assertEqual([args[2] for args, _ in snapshot_call.call_args_list],
                         ['config.yaml-private', 'clash-verge.yaml-private'])

    @patch('netlens.proxy_runtime.process_executable')
    @patch('netlens.proxy_runtime.subprocess.run')
    def test_netstat_fallback_validates_listener_port_and_owner(self, run, executable):
        def netstat_row(address, state, owner):
            return f'tcp4 0 0 {address} *.* {state} 0 0 131072 131072 {owner} 00000 00000000'

        command = ['/usr/sbin/netstat', '-anv', '-p', 'tcp']
        executable.return_value = '/Library/Application Support/clash-verge-service/cores/verge-mihomo'
        unrelated = netstat_row('127.0.0.1.19090', 'LISTEN', 'unknown:123')
        established = netstat_row('127.0.0.1.9090', 'ESTABLISHED', 'unknown:123')
        listener = netstat_row('127.0.0.1.9090', 'LISTEN', 'verge-mihomo:456')
        run.side_effect = [Mock(returncode=1, stdout=''), Mock(returncode=0, stdout='\n'.join([unrelated, established, listener]))]
        verify_owner('http://127.0.0.1:9090', 'Clash Verge Rev')
        self.assertEqual(run.call_args.args[0], command)
        executable.assert_called_with(456)
        executable.return_value = '/tmp/verge-mihomo'
        run.side_effect = [Mock(returncode=1, stdout=''), Mock(returncode=0, stdout=listener)]
        with self.assertRaises(ValueError):
            verify_owner('http://127.0.0.1:9090', 'Clash Verge Rev')
        executable.side_effect = lambda pid: '/Library/Application Support/clash-verge-service/cores/verge-mihomo' if pid == 456 else '/usr/bin/unrelated'
        for other in (netstat_row('*.9090', 'LISTEN', owner) for owner in ('unrelated:1', 'verge-mihomo:0', ':123')):
            with self.subTest(row=other):
                run.side_effect = [Mock(returncode=1, stdout=''), Mock(returncode=0, stdout=listener + '\n' + other)]
                with self.assertRaises(ValueError):
                    verify_owner('http://127.0.0.1:9090', 'Clash Verge Rev')
        executable.side_effect = None
        executable.return_value = '/Applications/Clash Verge.app/verge-mihomo'
        for pid in (456, 789):
            with self.subTest(wildcard_pid=pid):
                wildcard = netstat_row('*.9090', 'LISTEN', f'verge-mihomo:{pid}')
                run.side_effect = [Mock(returncode=1, stdout=''), Mock(returncode=0, stdout=listener + '\n' + wildcard)]
                if pid == 456:
                    verify_owner('http://127.0.0.1:9090', 'Clash Verge Rev')
                else:
                    with self.assertRaises(ValueError):
                        verify_owner('http://127.0.0.1:9090', 'Clash Verge Rev')

    @patch('netlens.proxy_runtime.process_executable', return_value='/Applications/Clash Verge.app/verge-mihomo')
    @patch('netlens.proxy_runtime.process_output')
    def test_netstat_matches_target_address_and_family_independently(self, output, executable):
        for target, family, local, other_family, other in (
            ('http://127.0.0.1:9090', 'tcp4', '127.0.0.1', 'tcp6', '::1'),
            ('http://[::1]:9090', 'tcp6', '::1', 'tcp4', '127.0.0.1'),
        ):
            ignored = '\n'.join([
                f'{other_family} 0 0 {other}.9090 *.* LISTEN 0 0 0 0 unrelated:123',
                f'{other_family} 0 0 *.9090 *.* LISTEN 0 0 0 0 unrelated:123',
                f'{family} 0 0 192.0.2.1.9090 *.* LISTEN 0 0 0 0 unrelated:123',
                f'tcp46 0 0 {other}.9090 *.* LISTEN 0 0 0 0 unrelated:123',
            ])
            for listener_family in (family, 'tcp46'):
                for bind in (local, '*'):
                    with self.subTest(target=target, listener_family=listener_family, bind=bind):
                        listener = f'{listener_family} 0 0 {bind}.9090 *.* LISTEN 0 0 0 0 mihomo:456'
                        output.side_effect = ['', ignored + '\n' + listener]
                        executable.reset_mock()
                        verify_owner(target, 'Clash Verge Rev')
                        executable.assert_called_once_with(456)
            with self.subTest(target=target, listener='missing'), self.assertRaises(ValueError):
                output.side_effect = ['', ignored]
                verify_owner(target, 'Clash Verge Rev')

    @patch('netlens.proxy_runtime.process_executable')
    @patch('netlens.proxy_runtime.process_output')
    def test_lsof_checks_exact_address_and_validates_executable(self, output, executable):
        output.return_value = ('p123\nf1\ntIPv6\nn[::1]:9090\n'
                               'p234\nf1\ntIPv4\nn127.0.0.2:9090\n'
                               'p456\nf1\ntIPv4\nn127.0.0.1:9090\n')
        executable.return_value = '/Applications/Clash Verge.app/verge-mihomo'
        verify_owner('http://127.0.0.1:9090', 'Clash Verge Rev')
        executable.assert_called_once_with(456)
        output.assert_called_once()
        executable.return_value = '/untrusted/verge-mihomo'
        with self.assertRaisesRegex(ValueError, 'controller_owner_unknown'):
            verify_owner('http://[::1]:9090', 'Clash Verge Rev')
        executable.assert_called_with(123)

    @patch('netlens.proxy_runtime.process_executable', return_value='/Applications/Clash Verge.app/verge-mihomo')
    @patch('netlens.proxy_runtime.process_output')
    def test_lsof_ipv6_wildcard_needs_netstat_to_verify_ipv4(self, output, executable):
        lsof = 'p456\nf1\ntIPv6\nn*:9090\n'
        output.side_effect = [lsof, 'tcp6 0 0 *.9090 *.* LISTEN 0 0 0 0 mihomo:456']
        with self.assertRaises(ValueError):
            verify_owner('http://127.0.0.1:9090', 'Clash Verge Rev')
        executable.assert_not_called()
        output.side_effect = [lsof, 'tcp46 0 0 *.9090 *.* LISTEN 0 0 0 0 mihomo:456']
        verify_owner('http://127.0.0.1:9090', 'Clash Verge Rev')
        executable.assert_called_once_with(456)

    @patch('netlens.proxy_runtime.snapshot', return_value={'status': 'ok'})
    @patch('netlens.proxy_runtime.process_executable')
    @patch('netlens.proxy_runtime.process_output')
    def test_localhost_sends_secret_only_to_verified_ipv6_listener(self, output, executable, snapshot_call):
        self.write_config('config.yaml', 'localhost:9002')
        listener = 'tcp6 0 0 ::1.9002 *.* LISTEN 0 0 0 0 mihomo:456'
        executable.side_effect = {123: '/usr/bin/unrelated', 456: '/Applications/Clash Verge.app/verge-mihomo'}.get
        for ipv4 in ('', '\ntcp4 0 0 *.9002 *.* LISTEN 0 0 0 0 unrelated:123'):
            with self.subTest(ipv4=bool(ipv4)):
                output.side_effect = ['verge-mihomo', '', listener + ipv4, '', listener + ipv4]
                snapshot_call.reset_mock()
                client, = collect_proxy_runtime(self.home)['clients']
                self.assertEqual(client['status'], 'ok')
                snapshot_call.assert_called_once_with('Clash Verge Rev', 'http://[::1]:9002', 'config.yaml-private')

    @patch('netlens.proxy_runtime.snapshot')
    @patch('netlens.proxy_runtime.process_executable', return_value='/usr/bin/unrelated')
    @patch('netlens.proxy_runtime.process_output')
    def test_tcp_controller_ownership_failure_sends_no_request(self, processes, executable, snapshot_call):
        self.write_config('config.yaml', '127.0.0.1:9002')
        processes.side_effect = ['verge-mihomo', 'p123\nf1\ntIPv4\nn127.0.0.1:9002\n']
        client, = collect_proxy_runtime(self.home)['clients']
        self.assertTrue(client['running'])
        self.assertEqual(client['status'], 'unknown')
        snapshot_call.assert_not_called()

    @patch('netlens.proxy_runtime.snapshot', return_value={'running': True, 'status': 'ok'})
    @patch('netlens.proxy_runtime.process_output', return_value='verge-mihomo\n')
    def test_unix_config_requires_existing_socket_and_uses_read_only_transport(self, processes, snapshot_call):
        path = self.home / 'a.sock'
        (self.clash / 'config.yaml').write_text(f'external-controller-unix: "{path}"\nsecret: demo\n', encoding='utf-8')
        path.touch()
        self.assertEqual(collect_proxy_runtime(self.home)['clients'][0]['status'], 'unknown')
        snapshot_call.assert_not_called()
        path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            self.assertEqual(collect_proxy_runtime(self.home)['clients'][0]['status'], 'ok')
            snapshot_call.assert_called_once_with('Clash Verge Rev', path.resolve(), 'demo', unix_request)

    def test_unix_path_rejects_relative_missing_and_escaped_paths(self):
        for path in ('relative.sock', str(self.home / 'missing.sock')):
            with self.subTest(path=path), self.assertRaises((OSError, ValueError)):
                unix_endpoint(path, self.home)
        link = self.home / 'escape.sock'
        link.symlink_to('/dev/null')
        with self.assertRaises(ValueError):
            unix_endpoint(str(link), self.home)

    @patch('netlens.proxy_runtime.socket.socket')
    @patch('netlens.proxy_runtime.unix_peer_pid', return_value=123)
    @patch('netlens.proxy_runtime.process_executable', return_value='/usr/bin/python3')
    def test_unix_checks_connected_peer_before_sending_secret(self, process, peer, socket_factory):
        with self.assertRaises(ValueError):
            unix_request(self.home / 'fake.sock', 'private-secret', '/configs')
        process.assert_called_once_with(123)
        socket_factory.return_value.sendall.assert_not_called()
        socket_factory.return_value.close.assert_called_once()

    @patch('netlens.proxy_runtime.socket.socket')
    @patch('netlens.proxy_runtime.unix_peer_pid', return_value=123)
    @patch('netlens.proxy_runtime.process_executable', return_value='/Applications/Clash Verge.app/verge-mihomo')
    def test_unix_get_auth_and_json_response(self, process, peer, socket_factory):
        from io import BytesIO

        body = b'{"mode":"rule"}'
        sock = socket_factory.return_value
        sock.makefile.return_value = BytesIO(b'HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n' + body)
        self.assertEqual(unix_request(self.home / 'fake.sock', 'private-secret', '/configs'), {'mode': 'rule'})
        socket_factory.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
        wire = sock.sendall.call_args.args[0]
        self.assertTrue(wire.startswith(b'GET /configs HTTP/1.1\r\n'))
        self.assertIn(b'Authorization: Bearer private-secret\r\n', wire)

    @patch('netlens.proxy_runtime.socket.socket')
    @patch('netlens.proxy_runtime.unix_peer_pid', return_value=123)
    @patch('netlens.proxy_runtime.process_executable')
    def test_unix_rejects_clash_like_names_outside_trusted_paths(self, process, peer, socket_factory):
        for executable in (
            'verge-mihomo',
            str(self.home / 'Clash Verge.app' / 'verge-mihomo'),
            '/Applications/Clash Verge.app-copy/Contents/MacOS/verge-mihomo',
            '/Applications/Clash Verge.app/../verge-mihomo',
        ):
            with self.subTest(executable=executable):
                process.return_value = executable
                with self.assertRaisesRegex(ValueError, 'controller_owner_unknown'):
                    unix_request(self.home / 'fake.sock', 'private-secret', '/configs')
        socket_factory.return_value.sendall.assert_not_called()

    @patch('netlens.proxy_runtime.socket.socket')
    @patch('netlens.proxy_runtime.unix_peer_pid', return_value=123)
    @patch('netlens.proxy_runtime.process_executable',
           return_value='/Library/Application Support/clash-verge-service/clash-verge-service')
    def test_unix_trusted_service_can_receive_authentication(self, process, peer, socket_factory):
        from io import BytesIO

        sock = socket_factory.return_value
        sock.makefile.return_value = BytesIO(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}')
        self.assertEqual(unix_request(self.home / 'fake.sock', 'private-secret', '/configs'), {})
        self.assertIn(b'Authorization: Bearer private-secret\r\n', sock.sendall.call_args.args[0])

    def test_process_executable_resolves_running_python(self):
        executable = Path(process_executable(os.getpid()))
        self.assertTrue(executable.is_absolute())
        self.assertTrue(executable.is_file())
        self.assertTrue(executable.name.lower().startswith('python'))
        with self.assertRaisesRegex(ValueError, 'controller_owner_unknown'):
            process_executable(0)

    def test_snapshot_removes_secret_even_if_echoed_in_selected_fields(self):
        secret = 'synthetic-private-secret'
        replies = {
            '/configs': {'mode': 'rule'},
            '/proxies': {'proxies': {secret: {'now': 'node-' + secret}}},
            '/connections': {'connections': [{'chains': [secret], 'rulePayload': secret}]},
        }
        client = snapshot('Stash', 'http://127.0.0.1:9090', secret, lambda e, s, path: replies[path])
        self.assertTrue(client['running'])
        self.assertEqual(client['status'], 'ok')
        self.assertNotIn(secret, str(client))


class ClientRecognitionTests(unittest.TestCase):
    def test_system_extensions_are_reported_without_duplicate_clients(self):
        proxifier = 'com.initex.proxifier.v3.macos.ProxifierExtension'
        tailscale = 'io.tailscale.ipn.macsys.network-extension'
        paths = '\n'.join((
            f'/Library/SystemExtensions/test/{proxifier}.systemextension/Contents/MacOS/{proxifier}',
            '/Applications/Proxifier.app/Contents/MacOS/Proxifier',
            f'/Library/SystemExtensions/test/{tailscale}.systemextension/Contents/MacOS/{tailscale}',
            '/Applications/Stash.app/PlugIns/StashIntents.appex/Contents/MacOS/StashTunnel',
        ))
        with tempfile.TemporaryDirectory() as directory, \
             patch('netlens.proxy_runtime.process_output', return_value=paths) as ps:
            clients = collect_proxy_runtime(directory)['clients']
            self.assertEqual([client['app'] for client in clients], ['Proxifier', 'Tailscale'])
            for client in clients:
                self.assertTrue(client['running'])
                self.assertTrue(client['system_extension'])
                self.assertEqual(client['status'], 'unsupported')
                self.assertIn('已检测到系统网络扩展', client['reason'])
                self.assertNotIn('/Library/SystemExtensions', str(client))
            ps.reset_mock()
            client, = collect_proxy_runtime(directory, process_apps={'Proxifier'},
                                            system_extension_apps={'Proxifier'})['clients']
            self.assertIn('已检测到系统网络扩展', client['reason'])
            ps.assert_not_called()

    def test_merge_gui_core_and_bindings_without_dispatching_other_control_apis(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch('netlens.proxy_runtime.verify_owner') as verify, \
             patch('netlens.proxy_runtime.snapshot') as snapshot_call, \
             patch('netlens.proxy_runtime.process_output') as ps:
            ps.return_value = '\n'.join((
                '/Applications/ClashX Pro.app/Contents/MacOS/ClashX Pro',
                '/Applications/ClashX Pro.app/Contents/Resources/mihomo',
                '/Applications/Stash.app/Contents/PlugIns/StashWidget.appex/Contents/MacOS/Stash',
                '/Applications/Proxyman.app/Contents/MacOS/Proxyman',
            ))
            owners = [dict(process='mihomo', app='ClashX Pro', port=7897, source='system'),
                      dict(process='custom-proxy-core', port=10808, source='manual')]
            result = collect_proxy_runtime(directory, listener_owners=[*owners, *owners])
            clients = {client['app']: client for client in result['clients']}
            self.assertEqual(len(clients), len(result['clients']))
            self.assertEqual(set(clients), {'ClashX Pro', 'custom-proxy-core', 'Proxyman'})
            self.assertEqual(clients['ClashX Pro']['listener_processes'], ['mihomo'])
            self.assertEqual(clients['ClashX Pro']['listener_ports'], [7897])
            self.assertIn('系统代理端口 7897', clients['ClashX Pro']['reason'])
            self.assertIn('手动对照代理端口 10808', clients['custom-proxy-core']['reason'])
            for client in clients.values():
                self.assertEqual(client['status'], 'unsupported')
                self.assertTrue(client['running'])
                self.assertTrue(client['manual_steps'])
                self.assertFalse(client['mode'])
            self.assertNotIn('/Applications', str(result))
            verify.assert_not_called()
            snapshot_call.assert_not_called()

    def test_generic_mihomo_does_not_use_leftover_clash_controller(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch('netlens.proxy_runtime.verify_owner') as verify, \
             patch('netlens.proxy_runtime.process_output') as ps:
            folder = Path(directory) / 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev'
            folder.mkdir(parents=True)
            (folder/'config.yaml').write_text('external-controller: 127.0.0.1:9090\nsecret: private\n')
            clients = collect_proxy_runtime(directory, process_apps=['mihomo'], listener_owners=[
                dict(process='mihomo', port=7897, source='system')])['clients']
            self.assertEqual({c['app']: c['status'] for c in clients},
                             {'Clash Verge Rev': 'not_running', 'mihomo': 'unsupported'})
            self.assertNotIn('private', str(clients))
            verify.assert_not_called()
            ps.assert_not_called()
