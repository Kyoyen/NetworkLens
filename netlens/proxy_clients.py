"""本机进程显示名。此识别表仅用于展示，不授予读取控制接口或密钥的权限。"""
import re


# 名称精确匹配、忽略大小写。别名包括独有的内核、服务以及产品使用的旧名称。
_CLIENT_ALIASES = {
    'Clash Verge Rev': ('Clash Verge', 'clash-verge', 'clash-verge-rev', 'verge-mihomo',
                        'verge-mihomo-alpha', 'clash-verge-service'),
    'ClashX': (),
    'ClashX Pro': ('ClashXPro',),
    'ClashX Meta': ('ClashX.Meta', 'ClashXMeta'),
    'Clash Nyanpasu': ('clash-nyanpasu', 'clash-nyanpasu-service'),
    'Clash Party': ('Mihomo Party', 'mihomo-party', 'clash-party'),
    'FlClash': ('FlClashCore', 'FlClashHelper'),
    'Stash': ('StashTunnel',),
    'Surge': ('Surge 5', 'Surge 6', 'Surge Dashboard', 'SurgeDaemon', 'com.nssurge.surge-mac.helper'),
    'Quantumult X': ('QuantumultX',),
    'Loon': (),
    'Egern': (),
    'Shadowrocket': (),
    'SFM': ('sing-box for macOS',),
    'Hiddify': ('Hiddify Next', 'hiddify-core'),
    'v2rayU': (),
    'v2rayN': (),
    'V2Box': (),
    'Karing': ('karingService',),
    'NekoBox': ('nekobox_core',),
    'NekoRay': ('nekoray_core',),
    'ShadowsocksX-NG': ('ShadowsocksX-NG-R8',),
    'Tailscale': ('tailscaled',),
    'WireGuard': ('wireguard-go',),
    'Cloudflare WARP': ('warp-svc', 'CloudflareWARP', 'Cloudflare WARP Service'),
    'ZeroTier': ('zerotier-one',),
    'OpenVPN': ('OpenVPN Connect', 'OpenVPNConnect', 'ovpnagent', 'ovpnconnector'),
    'Cisco Secure Client': ('Cisco AnyConnect', 'Cisco AnyConnect Secure Mobility Client',
                            'AnyConnect', 'vpnagentd', 'vpnui'),
    'GlobalProtect': ('PanGPS', 'PanGPA'),
    'LetsVPN': ('LetsVPNService', '快连'),
    'Proxifier': ('ProxifierService',),
    'Proxyman': (),
    'Charles': ('Charles Proxy',),
    'mitmproxy': ('mitmdump', 'mitmweb'),
    'Whistle': (),
    # 独立运行的开源内核同样可以持有监听端口。
    'Clash': (),
    'mihomo': ('clash-meta',),
    'sing-box': (),
    'v2ray': (),
    'xray': (),
}
CLIENT_NAMES = frozenset(_CLIENT_ALIASES)
_BY_NAME = {
    alias.casefold(): client
    for client, aliases in _CLIENT_ALIASES.items()
    for alias in (client, *aliases)
}
_SHARED_CORES = {'Clash', 'mihomo', 'sing-box', 'v2ray', 'xray'}
_SHORT_NAME = re.compile(r'[A-Za-z0-9\u3400-\u4dbf\u4e00-\u9fff][A-Za-z0-9_\-\u3400-\u4dbf\u4e00-\u9fff]{0,62}\Z')
_TOKEN_PREFIX = re.compile(r'(?:sk-|gh[pousr]_|github_pat_|xox[abprs]-|AIza[\w-]{20}|(?:AKIA|ASIA)[A-Z0-9]{16}$)', re.I)
_OPAQUE_NAME = re.compile(r'(?:[a-zA-Z0-9]{32,}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})')
_SYSTEM_EXTENSIONS = {
    'com.initex.proxifier.v3.macos.proxifierextension': 'Proxifier',
    'proxifierextension': 'Proxifier',
    'io.tailscale.ipn.macsys.network-extension': 'Tailscale',
    'com.nssurge.surge-mac.ne': 'Surge',
    'com.west2online.clashxpro.clashxtun': 'ClashX Pro',
    'clashxtun': 'ClashX Pro',
    'ws.stash.app.stashtunnel': 'Stash',
    'stashtunnel': 'Stash',
}
_SYSTEM_EXTENSION_PATH = re.compile(r'/(?P<bundle>[a-z0-9._-]+)\.systemextension/Contents/MacOS/'
                                    r'(?P<name>[a-z0-9._-]+)\Z', re.I | re.ASCII)


def _valid_process_path(value):
    if not isinstance(value, str) or not value or len(value) > 4096 or not value.isprintable():
        return False
    if ('.appex/' in value.casefold() or '://' in value or '/..' in value
            or re.search(r'''[?=@"'\\]|\s[-/]''', value)):
        return False
    return '/' not in value or value.startswith('/')


def _system_extension(value):
    match = _SYSTEM_EXTENSION_PATH.search(value)
    if not match:
        return None, ''
    bundle, name = match.group('bundle', 'name')
    app = _SYSTEM_EXTENSIONS.get(bundle.casefold())
    # 扩展的可执行文件可以使用完整 bundle ID 或产品的短名。
    if app and (name.casefold() == bundle.casefold()
                or _SYSTEM_EXTENSIONS.get(name.casefold()) == app
                or _BY_NAME.get(name.casefold()) == app):
        return app, name
    return None, ''


def identify_system_extension(executable):
    """识别进程列表中的已知系统网络扩展，仅用于展示。"""
    return _system_extension(executable)[0] if _valid_process_path(executable) else None


def safe_process_name(value):
    """从 ps 的 comm 或套接字进程名取可显示的名称。"""
    if not _valid_process_path(value):
        return ''
    if '.systemextension/' in value.casefold():
        return _system_extension(value)[1]
    name = value.rsplit('/', 1)[-1]
    if name.casefold() in _BY_NAME or name.casefold() in _SYSTEM_EXTENSIONS:
        return name
    # 未知监听进程可用短名展示；拒绝复杂文本、地址、令牌前缀和参数。
    if (_SHORT_NAME.fullmatch(name) and any(c.isalpha() for c in name)
            and not _TOKEN_PREFIX.match(name) and not _OPAQUE_NAME.fullmatch(name)):
        return name
    return ''


def identify_client(executable):
    """将可见进程映射为客户端名。独立内核保留自己的名称。"""
    if isinstance(executable, str) and '.systemextension/' in executable.casefold():
        return identify_system_extension(executable)
    name = safe_process_name(executable)
    if not name:
        return None
    client = _BY_NAME.get(name.casefold())
    parts = executable.split('/')
    if client in _SHARED_CORES or client == 'ClashX':
        # 同一 mihomo 或 sing-box 可服务多种客户端。只按其所在应用包归属，
        # 不以另一款 GUI 同时运行作为二者相关的证据。
        for index in range(len(parts) - 1, 0, -1):
            if parts[index].casefold().endswith('.app'):
                bundle = _BY_NAME.get(parts[index][:-4].casefold())
                if bundle and parts[index + 1:index + 2] == ['Contents']:
                    if client in _SHARED_CORES or bundle in ('ClashX', 'ClashX Pro', 'ClashX Meta'):
                        return bundle
                break
    return client
