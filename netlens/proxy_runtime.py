"""Read-only local proxy controller snapshots. Credentials never enter result objects."""
from concurrent.futures import ThreadPoolExecutor
import ctypes
from datetime import datetime
import http.client
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import socket
import stat
import struct
import subprocess
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

LIMIT = 2 * 1024 * 1024
EXPECTED = {'Stash': ('stash',), 'Clash Verge Rev': ('clash', 'mihomo', 'verge')}
CLASH_INSTALL_ROOTS = (
    Path('/Applications/Clash Verge.app'),
    Path('/Library/Application Support/clash-verge-service'),
)
STASH_INSTALL_ROOTS = (
    Path('/Applications/Stash.app'),
    Path('/Library/Application Support/Stash'),
)
INSTALL_ROOTS = {'Stash': STASH_INSTALL_ROOTS, 'Clash Verge Rev': CLASH_INSTALL_ROOTS}
MANUAL = {
 'Stash': ['打开 Stash，查看首页的规则／全局／直连模式。', '在策略组页面记录相关组当前选择；在「连接」中找到故障网址，查看命中规则和代理链。', '如果希望自动读取，在 Stash 设置中核对本机控制端口及外部访问状态；不要公开 API 密钥或开启不需要的局域网访问。'],
 'Clash Verge Rev': ['打开 Clash Verge Rev，在首页核对规则／全局／直连模式。', '在「代理」查看相关策略组选择，在「连接」找到故障网址并查看规则与代理链。', '在应用设置中核对外部控制器是否启用及本机地址；不要将密钥填入备注或报告。'],
 'Shadowrocket': ['打开 Shadowrocket 查看全局路由模式。', '查看所选节点，并在连接记录中找到故障网址，记录命中规则。', '此版本尚无经过验证的 Shadowrocket 本机控制接口，请手动补充上述文字；遮住订阅链接、账号与密钥。']}


def scalar(value):
    value = value.strip()
    if value.startswith('"'):
        try: return json.JSONDecoder().raw_decode(value)[0]
        except ValueError: return ''
    if value.startswith("'"):
        quoted = re.match(r"^'((?:[^']|'')*)'(?:\s*#.*)?$", value)
        return quoted[1].replace("''", "'") if quoted else ''
    return value.split(' #', 1)[0].strip()


def loopback_endpoint(value):
    if not isinstance(value, str): raise ValueError('controller')
    parsed = urlsplit(value if '://' in value else 'http://' + value)
    if parsed.scheme != 'http' or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/'):
        raise ValueError('controller')
    if parsed.hostname != 'localhost' and not ipaddress.ip_address(parsed.hostname or '').is_loopback: raise ValueError('controller')
    if not parsed.port: raise ValueError('controller')
    # Use a numeric loopback address so resolving localhost cannot redirect a request.
    return f'http://127.0.0.1:{parsed.port}' if parsed.hostname == 'localhost' else f'http://{parsed.netloc}'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


def request(endpoint, secret, path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    headers = {'Authorization': 'Bearer ' + secret} if secret else {}
    req = urllib.request.Request(endpoint + path, headers=headers, method='GET')
    with opener.open(req, timeout=1.5) as response:
        return read_response(response)


def read_response(response):
    data = response.read(LIMIT + 1)
    if len(data) > LIMIT: raise ValueError('response_too_large')
    result = json.loads(data)
    if not isinstance(result, dict): raise ValueError('response_format')
    return result


def unix_endpoint(value, home):
    candidate = Path(value)
    if not candidate.is_absolute():
        raise ValueError('controller_socket')
    try:
        candidate = candidate.resolve(strict=True)
    except RuntimeError as exc:
        raise ValueError('controller_socket') from exc
    roots = (Path('/tmp').resolve(), Path('/var/folders').resolve(), home.resolve())
    if not any(root in candidate.parents for root in roots) or not stat.S_ISSOCK(candidate.stat().st_mode):
        raise ValueError('controller_socket')
    return candidate


def unix_peer_pid(sock):
    if sys.platform == 'darwin':
        # Darwin sys/un.h; these constants are absent from some Python builds.
        return sock.getsockopt(getattr(socket, 'SOL_LOCAL', 0), getattr(socket, 'LOCAL_PEERPID', 2))
    if hasattr(socket, 'SO_PEERCRED'):
        return struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))[0]
    raise ValueError('controller_owner_unknown')


def process_executable(pid):
    if pid <= 0:
        raise ValueError('controller_owner_unknown')
    if sys.platform == 'darwin':
        # ps comm can report argv[0]; use the kernel's executable path.
        proc_pidpath = ctypes.CDLL('/usr/lib/libproc.dylib').proc_pidpath
        proc_pidpath.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
        buffer = ctypes.create_string_buffer(4096)
        if proc_pidpath(pid, buffer, len(buffer)) <= 0:
            raise ValueError('controller_owner_unknown')
        return os.fsdecode(buffer.value)
    return os.readlink(f'/proc/{pid}/exe')


def process_output(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=2)
        return result.stdout if result.returncode == 0 else ''
    except (OSError, subprocess.TimeoutExpired):
        return ''


def expected_owner(name, app):
    return any(keyword in Path(name).name.lower() for keyword in EXPECTED[app])


def trusted_executable(value, app):
    path = Path(value)
    if not path.is_absolute():
        return False
    try:
        executable = path.resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    roots = INSTALL_ROOTS.get(app, ())
    return (expected_owner(executable.name, app)
            and any(root in executable.parents for root in roots))


def trusted_clash_executable(value):
    return trusted_executable(value, 'Clash Verge Rev')


class UnixController(http.client.HTTPConnection):
    def __init__(self, endpoint):
        super().__init__('localhost', timeout=1.5)
        self.endpoint = endpoint

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(str(self.endpoint))
            if not trusted_clash_executable(process_executable(unix_peer_pid(sock))):
                raise ValueError('controller_owner_unknown')
        except (ValueError, OSError):
            sock.close()
            raise
        self.sock = sock


def unix_request(endpoint, secret, path):
    connection = UnixController(endpoint)
    try:
        connection.request('GET', path, headers={'Authorization': 'Bearer ' + secret} if secret else {})
        with connection.getresponse() as response:
            if response.status != 200:
                raise urllib.error.HTTPError('http://localhost' + path, response.status, '', None, None)
            return read_response(response)
    finally:
        connection.close()


def text(value, secret=''):
    # No arbitrary controller object or exception message is persisted.
    value = str(value) if isinstance(value, (str, int, float)) else ''
    return (value.replace(secret, '[已移除]') if secret else value)[:300]


def snapshot(app, endpoint, secret, fetch=request):
    out = {'app': app, 'running': True, 'status': 'unknown', 'source': '本机只读控制接口', 'mode': '', 'groups': [], 'connections': [], 'reason': '', 'manual_steps': MANUAL[app], 'errors': []}

    def clean(value):
        return text(value, secret)

    results = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {name: pool.submit(fetch, endpoint, secret, path) for name,path in [('configs','/configs'),('proxies','/proxies'),('connections','/connections')]}
        for name, future in futures.items():
            try: results[name] = future.result()
            except urllib.error.HTTPError as exc:
                out['errors'].append({'part':name,'reason':'控制接口需要有效认证，未读取到可用密钥。' if exc.code in (401,403) else f'控制接口返回 HTTP {exc.code}。'})
            except (OSError, ValueError, http.client.HTTPException):
                out['errors'].append({'part':name,'reason':'本机控制接口未响应、响应超时或格式不受支持；可能未启用或端口已改变。'})
    mode = results.get('configs',{}).get('mode')
    if mode in ('rule','global','direct','script') and (not secret or secret not in mode): out['mode'] = mode
    proxies = results.get('proxies',{}).get('proxies',{})
    if isinstance(proxies,dict):
        for name,p in list(proxies.items())[:512]:
            if isinstance(p,dict) and 'now' in p:
                out['groups'].append({'name':clean(name),'type':clean(p.get('type')),'selected':clean(p.get('now'))})
    connections = results.get('connections',{}).get('connections',[])
    if isinstance(connections,list):
        out['connection_count'] = len(connections)
        out['connections_truncated'] = len(connections)>128
        for conn in connections[:128]:
            if not isinstance(conn,dict): continue
            meta=conn.get('metadata',{})
            if not isinstance(meta,dict): meta={}
            out['connections'].append({'host':clean(meta.get('host')), 'destination_ip':clean(meta.get('destinationIP')), 'destination_port':clean(meta.get('destinationPort')), 'network':clean(meta.get('network')), 'rule':clean(conn.get('rule')), 'rule_payload':clean(conn.get('rulePayload')), 'chains':[clean(x) for x in conn.get('chains',[])[:16]] if isinstance(conn.get('chains'),list) else [], 'start':clean(conn.get('start'))})
    for part, valid in [('configs', bool(out['mode'])), ('proxies', isinstance(results.get('proxies', {}).get('proxies'), dict)), ('connections', isinstance(results.get('connections', {}).get('connections'), list))]:
        if part in results and not valid:
            out['errors'].append({'part': part, 'reason': '控制接口响应缺少所需字段或格式不受支持。'})
    out['status'] = 'ok' if out['mode'] and len(results)==3 and not out['errors'] else 'partial' if results else 'unknown'
    out['reason'] = '已读取当前模式、策略组选择及连接快照。' if out['status']=='ok' else '部分信息未取得，详见分项原因。'
    return out


def _netstat_matches_port(address, port):
    host, sep, addr_port = address.rpartition('.')
    return sep == '.' and addr_port == str(port) and host in ('127.0.0.1', '::1', '*', 'localhost')


def verify_owner(endpoint, app):
    """Only send saved controller credentials to the expected local application."""
    port = urlsplit(endpoint).port
    output = process_output(['/usr/sbin/lsof', '-nP', '-iTCP:' + str(port), '-sTCP:LISTEN', '-F', 'c'])
    owners = [line[1:] for line in output.splitlines() if line.startswith('c')]
    if owners:
        if any(not expected_owner(owner, app) for owner in owners):
            raise ValueError('controller_owner_unknown')
        return
    output = process_output(['/usr/sbin/netstat', '-anv', '-p', 'tcp'])
    pids = []
    for line in output.splitlines():
        fields = line.split(maxsplit=6)
        if (len(fields) >= 6 and fields[0] in ('tcp', 'tcp4', 'tcp6', 'tcp46')
                and _netstat_matches_port(fields[3], port) and fields[5] == 'LISTEN'):
            # rxbytes, txbytes, rhiwat, shiwat, then the listener's process:pid.
            owner = re.match(r'^\d+\s+\d+\s+\d+\s+\d+\s+([^:]+):([1-9]\d*)(?:\s|$)', fields[6]) if len(fields) == 7 else None
            if not owner:
                raise ValueError('controller_owner_unknown')
            pids.append(int(owner[2]))
    if not pids:
        raise ValueError('controller_owner_unknown')
    for pid in pids:
        try:
            exe = process_executable(pid)
        except OSError as exc:
            raise ValueError('controller_owner_unknown') from exc
        if not trusted_executable(exe, app):
            raise ValueError('controller_owner_unknown')


def client_status(app, status, reason, *, running=True):
    return dict(app=app, running=running, status=status, mode='', groups=[],
                connections=[], reason=reason, manual_steps=MANUAL[app])


def clash_snapshot(paths, home):
    failed_snapshot = None
    for path in paths:
        try:
            if not path.is_file():
                continue
            with path.open('rb') as config_file:
                data = config_file.read(LIMIT + 1)
            if len(data) > LIMIT:
                continue
            config = {}
            for line in data.decode('utf-8-sig').splitlines():
                field = re.match(r'^(external-controller(?:-unix)?|secret):\s*(.*)$', line)
                if field:
                    config[field[1]] = scalar(field[2])
        except (OSError, ValueError):
            continue
        secret = config.get('secret', '')
        if config.get('external-controller-unix'):
            try:
                endpoint = unix_endpoint(config['external-controller-unix'], home)
                result = snapshot('Clash Verge Rev', endpoint, secret, unix_request)
                if result['status'] != 'unknown':
                    return result
                if failed_snapshot is None:
                    failed_snapshot = result
            except (OSError, ValueError):
                pass
        if config.get('external-controller'):
            try:
                endpoint = loopback_endpoint(config['external-controller'])
                verify_owner(endpoint, 'Clash Verge Rev')
                result = snapshot('Clash Verge Rev', endpoint, secret)
                if result['status'] != 'unknown':
                    return result
                if failed_snapshot is None:
                    failed_snapshot = result
            except (OSError, ValueError):
                pass
    return failed_snapshot or client_status('Clash Verge Rev', 'unknown',
        '未能验证本机控制端口或 Unix socket 的归属，请核对软件中的控制接口设置。')


def collect_proxy_runtime(home=None):
    home = Path(home or Path.home())
    clients = []
    processes = [name.strip() for name in process_output(['/bin/ps', '-axo', 'comm=']).splitlines()]
    def config_only(app):
        if processes:
            return client_status(app, 'not_running', '未运行（仅发现本机配置）', running=False)
        return client_status(app, 'unknown', '发现本机配置，当前无法读取进程列表，无法确认运行状态。', running=False)

    stash=home/'Library/Group Containers/group.ws.stash.app/Library/Preferences/group.ws.stash.app.plist'
    if any(expected_owner(name, 'Stash') for name in processes):
        try:
            settings = {}
            if stash.is_file():
                with stash.open('rb') as preferences:
                    data = preferences.read(LIMIT + 1)
                if len(data) > LIMIT:
                    raise ValueError('large')
                settings = plistlib.loads(data)
            secret = settings.get('stash-device-secret', '') if isinstance(settings, dict) else ''
            if not isinstance(secret,str): secret=''
            verify_owner('http://127.0.0.1:9090', 'Stash')
            clients.append(snapshot('Stash','http://127.0.0.1:9090',secret))
        except (OSError,ValueError,plistlib.InvalidFileException):
            clients.append(client_status('Stash', 'unknown', '未能确认 Stash 的本机 9090 控制端口或读取其认证偏好。'))
    elif stash.is_file():
        clients.append(config_only('Stash'))
    clash = home/'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev'
    paths = [clash / name for name in ('config.yaml', 'clash-verge.yaml')]
    if any(expected_owner(name, 'Clash Verge Rev') for name in processes):
        clients.append(clash_snapshot(paths, home))
    elif any(path.is_file() for path in paths):
        clients.append(config_only('Clash Verge Rev'))
    if any('shadowrocket' in Path(name).name.lower() for name in processes):
        clients.append(client_status('Shadowrocket', 'unsupported', '尚未适配此软件的本机控制接口。'))
    return {'captured_at':datetime.now().astimezone().isoformat(timespec='seconds'),'clients':clients,'limitations':['策略组的当前选择不等于所有网站实际使用的出口；请结合对应连接的代理链。','连接快照只覆盖读取时接口返回的连接，已结束的短连接可能未出现；空列表不能证明没有命中规则。','仅读取模式、策略组选择和连接摘要；不读取节点服务器配置、订阅、请求头或请求体。']}
