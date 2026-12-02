import unittest

from netlens.proxy_clients import CLIENT_NAMES, identify_client, identify_system_extension, safe_process_name


class ProxyClientsTest(unittest.TestCase):
    def test_mainstream_clients_from_comm_and_aliases(self):
        cases = {
            'clash-verge': 'Clash Verge Rev', 'ClashX': 'ClashX', 'ClashXPro': 'ClashX Pro',
            'ClashX.Meta': 'ClashX Meta', 'clash-nyanpasu': 'Clash Nyanpasu',
            'Mihomo Party': 'Clash Party', 'clash-party': 'Clash Party', 'FlClash': 'FlClash',
            'Stash': 'Stash', 'Surge': 'Surge', 'Quantumult X': 'Quantumult X', 'Loon': 'Loon',
            'Egern': 'Egern', 'Shadowrocket': 'Shadowrocket', 'SFM': 'SFM', 'sing-box': 'sing-box',
            'Hiddify': 'Hiddify', 'V2rayU': 'v2rayU', 'v2rayn': 'v2rayN', 'V2Box': 'V2Box',
            'Karing': 'Karing', 'NekoBox': 'NekoBox', 'NekoRay': 'NekoRay',
            'ShadowsocksX-NG': 'ShadowsocksX-NG', 'tailscaled': 'Tailscale', 'WireGuard': 'WireGuard',
            'warp-svc': 'Cloudflare WARP', 'zerotier-one': 'ZeroTier', 'OpenVPN Connect': 'OpenVPN',
            'Cisco AnyConnect Secure Mobility Client': 'Cisco Secure Client',
            'PanGPS': 'GlobalProtect', 'LetsVPN': 'LetsVPN', 'Proxifier': 'Proxifier',
            'Proxyman': 'Proxyman', 'Charles': 'Charles', 'mitmweb': 'mitmproxy', 'Whistle': 'Whistle',
            'v2ray': 'v2ray', 'xray': 'xray', 'mihomo': 'mihomo',
        }
        for executable, client in cases.items():
            with self.subTest(executable=executable):
                self.assertIn(client, CLIENT_NAMES)
                self.assertEqual(identify_client('/Applications/' + executable), client)
                self.assertEqual(safe_process_name(executable), executable)

    def test_private_and_bundled_engines_share_the_gui_identity(self):
        names = ['/Applications/Clash Verge.app/Contents/MacOS/clash-verge',
                 '/opt/cores/verge-mihomo',
                 '/Applications/Clash Verge.app/Contents/Resources/mihomo']
        self.assertEqual({identify_client(name) for name in names}, {'Clash Verge Rev'})
        self.assertEqual(identify_client('/Applications/ClashX Pro.app/Contents/MacOS/ClashX'),
                         'ClashX Pro')
        self.assertEqual(identify_client('/Applications/SFM.app/Contents/Resources/bin/sing-box'),
                         'SFM')
        self.assertEqual(identify_client('/opt/cores/mihomo'), 'mihomo')
        self.assertEqual(identify_client('/home/Clash Verge.app-copy/mihomo'), 'mihomo')

    def test_app_extensions_helpers_and_substring_lookalikes(self):
        paths = [
            '/Applications/Stash.app/PlugIns/StashWidgetExtension.appex/Stash',
            '/Applications/Stash.app/Contents/PlugIns/StashIntents.ApPeX/Contents/MacOS/StashTunnel',
            '/Applications/Clash Verge.app/Contents/Frameworks/Updater.app/Contents/MacOS/Updater',
            'ShadowrocketWidget', 'surgeon', 'my-clash-labs', 'git-stash', 'timewarp', 'xrayviewer',
            '/Applications/Surge.app-pref-copy/Contents/MacOS/helper', 'node', 'java', 'w2', 'IPNExtension',
        ]
        for path in paths:
            with self.subTest(path=path):
                self.assertIsNone(identify_client(path))
        self.assertEqual(safe_process_name(paths[0]), '')

    def test_network_system_extension_executables(self):
        for bundle, app in {
            'com.initex.proxifier.v3.macos.ProxifierExtension': 'Proxifier',
            'ProxifierExtension': 'Proxifier',
            'io.tailscale.ipn.macsys.network-extension': 'Tailscale',
            'com.nssurge.surge-mac.ne': 'Surge',
            'ClashXTun': 'ClashX Pro',
            'ws.stash.app.StashTunnel': 'Stash',
        }.items():
            with self.subTest(bundle=bundle):
                folder = f'/Library/SystemExtensions/test-id/{bundle}'
                executable = f'{folder}.systemextension/Contents/MacOS/{bundle}'
                self.assertEqual(identify_system_extension(executable), app)
                self.assertEqual(identify_client(executable), app)
                self.assertEqual(safe_process_name(executable), bundle)
                for path in (f'{folder}.appex/Contents/MacOS/{bundle}',
                             f'{folder}.systemextension/Contents/MacOS/unrelated',
                             f'{folder}.systemextension/Contents/Resources/{bundle}', bundle):
                    self.assertIsNone(identify_system_extension(path))
                self.assertIsNone(identify_client(f'{folder}.appex/Contents/MacOS/{bundle}'))
        self.assertIsNone(identify_client('/opt/Unrelated.systemextension/Contents/MacOS/Stash'))

    def test_generic_names_and_unshareable_input(self):
        self.assertEqual(safe_process_name('/Users/Private Person/Tools/custom-proxy-core'), 'custom-proxy-core')
        for name in ('3proxy', '本机代理核心', '代理助手-2'):
            self.assertEqual(safe_process_name(name), name)
            self.assertIsNone(identify_client(name))
        self.assertIsNone(identify_client('custom-proxy-core'))
        for value in ('', None, 3200, '\x1b[31mcustom-proxy', '/Users/name/../Stash',
                      '/opt/bin/utility --config /Users/name/private', 'program /secret/key',
                      'program --secret=veryprivate', 'name:pid', 'https://private.example',
                      'account@company', 'sk-private-token', 'gho_private', 'AIza' + 'x' * 35,
                      'a1234567-1234-1234-abcd-0123456789ab', '1234', 'A' * 40, 'A' * 150, 'core\nStash'):
            with self.subTest(value=value):
                self.assertEqual(safe_process_name(value), '')
                self.assertIsNone(identify_client(value))
