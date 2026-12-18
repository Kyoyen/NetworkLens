"""Read-only macOS evidence collector. Standard library only; no shell execution."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import ipaddress
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import urlsplit, urlunsplit

from .proxy_clients import identify_client, identify_system_extension, safe_process_name

MAX_TARGETS = 6
DEFAULT_TARGETS = ['https://www.baidu.com/', 'https://www.apple.com/', 'https://github.com/',
                   'https://www.google.com/', 'https://chatgpt.com/']
_SYSTEM_PROXY = ('proxy', '系统代理配置', ['/usr/sbin/scutil', '--proxy'])
_TCP_LISTENERS = ('netstat_listeners', '系统 TCP 监听地址（仅保留本地监听项）', ['/usr/sbin/netstat', '-anv', '-p', 'tcp'])
# 端口只能用于推荐试用协议，无法据此确认服务属于代理软件。
_COMMON_PROXY_PORTS = {7897: 'http', 7890: 'http', 7891: 'socks5h', 6152: 'http', 6153: 'socks5h',
                       1080: 'socks5h', 1087: 'http', 10808: 'socks5h', 10809: 'http',
                       20170: 'socks5h', 20171: 'http'}
PROXY_KEYS = {'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'}
MAX_OUTPUT = 24000


def clean_text(text):
    text = str(text).replace(str(Path.home()), '~')
    text = re.sub(r'(https?://|socks5h?://)[^\s/@]+@', r'\1[凭据已移除]@', text, flags=re.I)
    text = re.sub(r'(?<![\w/])[^\s/@:]+:[^\s/@]+@(?=[A-Za-z0-9.\[])', '[凭据已移除]@', text)
    text = re.sub(r'(?i)(authorization|proxy-authorization|cookie|set-cookie|password|passwd|access_token|refresh_token|token|api[_-]?key|client_secret|secret)([\"\']?\s*[:=]\s*)[^\n,;]+', r'\1\2[已移除]', text)
    # Strip URL query and fragment; do not retain login or signed-link parameters.
    text = re.sub(r'(https?://[^\s?#<>]+)[?#][^\s<>]*', r'\1[参数已移除]', text)
    return ''.join(c for c in text if c in '\n\t' or (ord(c) >= 32 and ord(c) != 127))


def validate_targets(targets=None):
    targets = DEFAULT_TARGETS if targets is None else targets
    if not isinstance(targets, (list, tuple)) or not 1 <= len(targets) <= MAX_TARGETS:
        raise ValueError(f'请输入 1–{MAX_TARGETS} 个检测地址。')
    result = []
    for value in targets:
        if not isinstance(value, str) or len(value) > 512 or any(c.isspace() for c in value):
            raise ValueError('检测地址格式无效；请使用完整的 http:// 或 https:// 地址。')
        try:
            p = urlsplit(value)
            port = p.port
        except ValueError as exc:
            raise ValueError('检测地址的主机或端口格式不正确。') from exc
        if p.scheme not in ('http', 'https') or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment:
            raise ValueError('检测地址只接受 HTTP/HTTPS 主机和路径，请移除账号、密码、问号后的参数和 # 片段。')
        if port is not None and not 1 <= port <= 65535:
            raise ValueError('端口应在 1–65535 之间。')
        if not re.fullmatch(r'[A-Za-z0-9.\-:\[\]]+', p.netloc):
            raise ValueError('主机请使用英文域名或 IP 地址；国际化域名请先转换为 punycode。')
        result.append(urlunsplit((p.scheme, p.netloc, p.path or '/', '', '')))
    return list(dict.fromkeys(result))


def validate_target(value):
    """Validate and normalize one URL for the manager/UI contract."""
    return validate_targets([value])[0]


def validate_proxy(value):
    if not value:
        return ''
    if not isinstance(value, str) or len(value) > 200 or any(c.isspace() for c in value):
        raise ValueError('代理格式无效。')
    try:
        p = urlsplit(value)
        port = p.port
        local = p.hostname == 'localhost' or ipaddress.ip_address(p.hostname or '').is_loopback
    except ValueError as exc:
        raise ValueError('代理地址、主机或端口格式无效。') from exc
    if p.scheme not in ('http', 'socks5h') or not local or not port or p.username is not None or p.password is not None or p.path not in ('', '/') or p.query or p.fragment:
        raise ValueError('请填写本机回环地址、实际端口及 http:// 或 socks5h:// 协议，地址不能包含账号或密码。')
    return urlunsplit((p.scheme, p.netloc, '', '', ''))


def _netstat_owner(fields, header):
    named_pid = rb'([^:\s]+):([1-9]\d{0,9})'
    if header is None:
        # 无表头的简化输出只在存在唯一署名时采用。
        named = [m for token in fields[6:] if (m := re.fullmatch(named_pid, token))]
        if len(named) == 1:
            return safe_process_name(named[0][1].decode('utf-8', 'replace')), named[0][2].decode()
        return '', ''
    # Darwin 版本间列顺序不同；effective/delegated 进程不一定持有监听套接字。
    if b'pid' in header:
        index = header.index(b'pid')
        if index < len(fields) and re.fullmatch(rb'[1-9]\d{0,9}', fields[index]):
            return '', fields[index].decode()
    label = next((key for key in (b'process:pid', b'process', b'pid') if key in header), None)
    if not label:
        return '', ''
    index = header.index(label)
    for end in range(index + 1, min(index + 5, len(fields)) + 1):
        # 仅允许识别库中的多词进程名跨过空格，避免跨列读取后面的其他所有者。
        candidate = b' '.join(fields[index:end])
        match = re.fullmatch(rb'([^:]+):([1-9]\d{0,9})', candidate)
        if match:
            name = safe_process_name(match[1].decode('utf-8', 'replace'))
            if name:
                return name, match[2].decode()
            if end == index + 1:
                return '', match[2].decode()
            break
    if label == b'process' and index < len(fields):
        return safe_process_name(fields[index].decode('utf-8', 'replace')), ''
    return '', ''


def _netstat_listeners(lines):
    """只解析 LISTEN；进程和 PID 暂用于本轮端口反查，不作为原始输出返回。"""
    addresses = set()
    owners = set()
    header = None
    retained_size = 0
    complete = True
    for line in lines:
        if line.split(None, 1)[:1] == [b'Proto']:
            header = re.sub(rb'(Local|Foreign)\s+Address', rb'\1', line).lower().split()
            continue
        fields = line.split()
        if len(fields) < 6 or fields[0] not in (b'tcp4', b'tcp6', b'tcp46', b'tcp') or fields[5] != b'LISTEN':
            continue
        host, _, port = fields[3].decode('ascii', errors='replace').rpartition('.')
        if not re.fullmatch(r'[0-9]{1,5}', port) or not 1 <= int(port) <= 65535:
            complete = False
            continue
        if host != '*':
            try:
                address = ipaddress.ip_address(host.removeprefix('[').removesuffix(']'))
            except ValueError:
                complete = False
                continue
            host = f'[{address}]' if address.version == 6 else str(address)
        endpoint = f'{host}:{int(port)}'
        if endpoint not in addresses:
            retained_size += len(endpoint) + 1
            if retained_size > MAX_OUTPUT:
                complete = False
                break
            addresses.add(endpoint)
        name, pid = _netstat_owner(fields, header)
        if name or pid:
            owners.add((endpoint, fields[0].decode(), name, pid))
    return '\n'.join(sorted(addresses)), complete, owners


def _lsof_listeners(output):
    pid = name = family = ''
    for line in output.splitlines():
        tag, value = line[:1], line[1:]
        if tag == 'p':
            pid, name, family = value if value.isdigit() else '', '', ''
        elif tag == 'c':
            name = safe_process_name(value) if pid else ''
        elif tag == 't':
            family = {'IPv4': 'tcp4', 'IPv6': 'tcp6'}.get(value, '')
        elif tag == 'n':
            yield value, family, name, pid


def _proxy_listener_owners(records, process_index, system, manual):
    configured = [(urlsplit(url), 'system') for url in system]
    if manual:
        configured.append((urlsplit(manual), 'manual'))
    owners = set()
    for endpoint, family, name, pid in records:
        if pid in process_index:
            # comm 可以补全内核截短的名称，并识别同一 PID 的应用包或排除扩展。
            process_name, app = process_index[pid]
            if name and not process_name.casefold().startswith(name.casefold()):
                # 两份快照间进程可能已退出、PID 被复用，放弃有冲突的归属。
                continue
            name = process_name
        else:
            app = identify_client(name)
        if not name:
            continue
        host, _, port = endpoint.rpartition(':')
        host = host.strip('[]')
        for url, source in configured:
            if str(url.port) != port:
                continue
            hosts = ('127.0.0.1', '::1') if url.hostname == 'localhost' else (url.hostname,)
            for address in map(ipaddress.ip_address, hosts):
                wildcard = (host == '*' and (family in ('tcp46', f'tcp{address.version}')
                            or (family in ('', 'tcp') and url.hostname == 'localhost')))
                if wildcard or host in (str(address), '0.0.0.0' if address.version == 4 else '::'):
                    owners.add((name, app or '', url.port, source))
                    break
    return [dict(process=name, app=app, port=port, source=source)
            for name, app, port, source in sorted(owners)]


def run_command(item, timeout=5, env=None):
    """Bounded runtime and bounded returned evidence, including partial timeout output."""
    key, label, args = item
    start = time.monotonic()
    status, code, error = 'ok', None, ''
    transient = {}
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            completed = subprocess.run(args, stdout=out, stderr=err, timeout=timeout, env=env, stdin=subprocess.DEVNULL, check=False)
            code = completed.returncode
            if code:
                status = 'unknown'
        except subprocess.TimeoutExpired:
            status, error = 'unknown', f'命令超过 {timeout:g} 秒，已停止；可能有部分输出。'
        except (OSError, ValueError) as exc:
            status, error = 'unknown', f'无法运行：{type(exc).__name__}: {exc}'
        out.seek(0, 2)
        size = out.tell()
        if key == 'processes':
            # Inspect the entire ps stream before bounding the retained matches.
            # Taking its tail first can silently hide a long-running VPN process.
            index = {}
            system_extension_apps = set()
            out.seek(0)
            retained = bytearray()
            truncated = False
            for line in out:
                parts = line.strip().split(None, 1)
                if len(parts) != 2 or not parts[0].isdigit():
                    continue
                path = parts[1].decode('utf-8', errors='replace')
                client = identify_client(path)
                index[parts[0].decode()] = (safe_process_name(path), client)
                if client:
                    if identify_system_extension(path):
                        system_extension_apps.add(client)
                    room = MAX_OUTPUT - len(retained)
                    retained.extend(line[:room])
                    truncated = truncated or len(line) > room
            output = retained.decode('utf-8', errors='replace')
            transient['_process_index'] = index
            transient['_system_extension_apps'] = system_extension_apps
            if truncated:
                status = 'unknown'
                output += '\n[匹配的代理进程输出超过上限，仅保留前 24000 字节]'
            if not output:
                output = '未在已读取进程中匹配到常见代理/VPN 名称；这不能排除其他代理。'
        elif key == 'netstat_listeners':
            out.seek(0)
            output, complete, transient['_owners'] = _netstat_listeners(out)
            if not complete:
                status, error = 'unknown', '部分 TCP 监听地址无法解析或超过保留上限。'
        else:
            out.seek(max(0, size - MAX_OUTPUT))
            if key == 'listeners' and size > MAX_OUTPUT:
                # 尾段可能从某个进程名中间开始，舍弃这行并等下一个完整的 p 记录。
                out.readline()
            output = out.read(MAX_OUTPUT).decode('utf-8', errors='replace')
            if size > MAX_OUTPUT:
                status = 'unknown'
                output = f'[输出共 {size} 字节，仅保留末尾 {MAX_OUTPUT} 字节；结果不完整]\n' + output
        err.seek(0)
        error = '\n'.join(filter(None, [error, err.read(4000).decode('utf-8', errors='replace')]))
    if error and status == 'ok' and (not output.strip() or key == 'netstat_listeners'):
        status = 'unknown'
    if key == 'system_logs':
        lines = output.splitlines()
        if len(lines) > 200:
            output = '[仅保留末尾 200 行]\n' + '\n'.join(lines[-200:])
    return {**transient, 'id': key, 'label': label, 'command': clean_text(' '.join(args)), 'status': status,
            'output': clean_text(output), 'error': clean_text(error), 'duration_ms': round((time.monotonic() - start) * 1000), 'returncode': code}


def parse_proxy(text):
    fields = {}
    groups = []
    for line in text.splitlines():
        line = line.strip()
        if line == '}':
            if groups:
                groups.pop()
            continue
        key, sep, value = line.partition(' : ')
        if line.endswith('{'):
            groups.append(key if sep else '')
            if groups == ['', 'ExceptionsList']:
                fields['ExceptionsList'] = []
        elif groups == ['', 'ExceptionsList'] and sep:
            fields['ExceptionsList'].append(value)
        elif groups in ([], ['']):
            m = re.fullmatch(r'(\w+)\s*:\s*(.*?)', line)
            if m:
                fields[m[1]] = m[2]
    return fields


def parse_route(text):
    return {m.group(1): m.group(2).strip() for m in re.finditer(r'^\s*(interface|gateway|destination|mask):\s*(.+)$', text, re.M)}


def parse_dns_lookup(text):
    addresses = []
    for raw in re.findall(r'^\s*(?:ip_address|ipv6_address)\s*:\s*(\S+)', text, re.M):
        try:
            address = str(ipaddress.ip_address(raw))
        except ValueError:
            continue
        if address not in addresses:
            addresses.append(address)
    return addresses


def parse_vpn_services(text):
    services = []
    for line in text.splitlines():
        match = re.match(r'^\s*\*?\s*\(([^)]+)\)\s+[^\n]*?"([^"\n]+)"', line)
        if match:
            services.append({'name': match.group(2), 'status': match.group(1).strip()})
    return services


def _configured_proxy(fields, prefix):
    host = fields.get(prefix + 'Proxy')
    if not isinstance(host, str) or fields.get(prefix + 'User') or str(fields.get(prefix + 'RequiresPassword')) == '1':
        return ''
    host = '[' + host + ']' if ':' in host and not host.startswith('[') else host
    protocol = 'socks5h' if prefix == 'SOCKS' else 'http'
    try:
        return validate_proxy(f"{protocol}://{host}:{fields.get(prefix + 'Port', '')}")
    except ValueError:
        return ''


def proxy_from_system(fields):
    candidates, omitted = [], []
    for prefix in ('HTTPS', 'HTTP', 'SOCKS'):
        if str(fields.get(prefix + 'Enable')) != '1':
            continue
        address = _configured_proxy(fields, prefix)
        if not address:
            omitted.append(prefix)
        elif address not in candidates:
            candidates.append(address)
    return candidates, omitted


def system_proxy_for_target(fields, target):
    """只认适用于该网址的静态本机设置。PAC、绕过列表和未支持的配置不作为已验证的系统代理。"""
    if not isinstance(fields, dict) or not isinstance(target, str):
        return ''
    try:
        url = urlsplit(target)
        host = (url.hostname or '').lower().rstrip('.')
    except ValueError:
        return ''
    if not host or url.scheme not in ('http', 'https'):
        return ''
    if any(str(fields.get(key)) == '1' for key in ('ProxyAutoConfigEnable', 'ProxyAutoDiscoveryEnable')):
        return ''
    if str(fields.get('ExcludeSimpleHostnames')) == '1' and '.' not in host and ':' not in host:
        return ''
    exceptions = fields.get('ExceptionsList', [])
    if not isinstance(exceptions, list):
        return ''
    for rule in exceptions:
        if not isinstance(rule, str):
            return ''
        if '/' in rule:
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(rule, strict=False):
                    return ''
            except ValueError:
                continue
        elif fnmatchcase(host, rule.lower().rstrip('.')) or (rule.startswith('.') and host.endswith(rule.lower())):
            return ''
    for prefix in (url.scheme.upper(), 'SOCKS'):
        if str(fields.get(prefix + 'Enable')) == '1':
            return _configured_proxy(fields, prefix)
    return ''


def detect_local_proxies():
    """只读配置与本地监听表；不连接候选端口。"""
    config = run_command(_SYSTEM_PROXY, timeout=1)
    sockets = run_command(_TCP_LISTENERS, timeout=1)
    fields = parse_proxy(config['output']) if config['status'] == 'ok' else {}
    system, omitted = proxy_from_system(fields)
    status = config['status']
    if not system and (omitted or fields.get('ProxyAutoConfigEnable') == '1' or fields.get('ProxyAutoDiscoveryEnable') == '1'):
        status = 'unsupported'

    listeners = []
    configured = {urlsplit(url).port for url in system}
    for endpoint in sockets['output'].splitlines():
        host, _, port = endpoint.rpartition(':')
        if not port.isascii() or not port.isdigit() or len(port) > 5:
            continue
        number = int(port)
        if number in configured or number not in _COMMON_PROXY_PORTS:
            continue
        # 用回环地址测试通配监听；排除仅绑定物理网卡的服务。
        host = {'*': 'localhost', '0.0.0.0': '127.0.0.1', '[::]': '[::1]'}.get(host, host)
        try:
            url = validate_proxy(f'{_COMMON_PROXY_PORTS[number]}://{host}:{number}')
        except ValueError:
            continue
        if url not in listeners:
            listeners.append(url)
    return dict(system=system, listeners=listeners, system_status=status)


def classify_probe(code, http_code, stderr=''):
    if http_code:
        if code == 63:
            return 'warn', f'收到 HTTP {http_code}；网页内容达到工具的下载上限 1 MiB（约 1 MB），检查已停止。请在浏览器打开该网址确认页面能否使用。'
        if code == 28:
            return 'warn', f'收到 HTTP {http_code}；网页内容未在工具设定的 6 秒内下载完（curl 28）。请在浏览器打开同一网址，确认是否也一直加载。'
        if code != 0:
            return 'warn', f'收到 HTTP {http_code}，但网页内容下载失败（curl {code}）。原始信息中保留了错误原文。'
        if http_code >= 400:
            return 'warn', f'收到 HTTP {http_code}：这是 HTTP 错误状态码。请查看检查结果中的对应说明，并在浏览器打开同一网址阅读具体报错。'
        if 300 <= http_code < 400:
            return 'warn', f'收到 HTTP {http_code} 重定向状态码；网站要求访问另一个网址。工具没有访问新网址，请在浏览器打开原网址查看最终页面。'
        return 'ok', f'请求完成，HTTP {http_code}。本次结果仅覆盖该网址；登录、上传等功能需在对应应用中验证。'
    reasons = {5: '无法解析代理主机', 6: '无法解析目标域名', 7: '无法建立 TCP 连接', 28: '请求在时限内未完成', 35: 'TLS 握手失败', 60: '证书校验失败', 56: '接收数据失败', 52: '连接建立后未收到 HTTP 响应', 97: '代理握手失败'}
    return 'error' if code is not None else 'unknown', reasons.get(code, '未获得 HTTP 响应；请查看原始证据确认失败阶段') + f'（curl {code if code is not None else "未完成"}）。' + (' ' + clean_text(stderr).strip()[:500] if stderr else '')


def probe(target, proxy='', route='no_explicit_proxy'):
    label = '未额外指定代理' if not proxy else '指定本机代理 ' + proxy
    env = {k: v for k, v in os.environ.items() if k.lower() not in PROXY_KEYS}
    args = ['/usr/bin/curl', '--disable', '--silent', '--show-error', '--output', '/dev/null', '--connect-timeout', '3', '--max-time', '6', '--max-filesize', '1048576', '--proto', '=http,https', '--noproxy', '' if proxy else '*', '--proxy', proxy, '--write-out', '%{http_code}\t%{time_total}\t%{time_namelookup}\t%{time_connect}\t%{time_appconnect}\t%{remote_ip}\t%{time_starttransfer}', '--url', target]
    ev = run_command(('probe_' + route + '_' + target, label + ' → ' + target, args), timeout=6.5, env=env)
    parts = ev['output'].strip().split('\t')
    http_code, latency = 0, None
    timings = {}
    try:
        http_code = int(parts[0])
        latency = round(float(parts[1]) * 1000)
        timings = {name: round(float(parts[i]) * 1000) for i, name in [(2, 'dns_ms'), (3, 'connect_ms'), (4, 'tls_ms')]}
    except (ValueError, IndexError):
        pass
    if len(parts) > 5:
        timings['remote_ip'] = parts[5][:80]
    if len(parts) > 6:
        try: timings['ttfb_ms'] = round(float(parts[6]) * 1000)
        except ValueError: pass
    status, detail = classify_probe(ev['returncode'], http_code, ev['error'])
    return {'target': target, 'route': route, 'label': label, 'status': status, 'http_code': http_code, 'latency_ms': latency, 'detail': detail, 'returncode': ev['returncode'], 'transfer_complete': ev['returncode'] == 0, 'limits': {'connect_seconds': 3, 'total_seconds': 6, 'max_bytes': 1048576, 'follow_redirects': False}, **timings}, ev


PROBE_FINDING_TITLES = ('指定本机代理后收到 HTTP 响应，未指定代理时失败', '部分网站测试失败，未收到 HTTP 响应', '部分网站返回 HTTP 错误状态码')


def probe_findings(sample):
    from .diagnosis import comparison_only, trusted_system_probe

    probes = sample.get('probes') or []
    primary = [p for p in probes if not comparison_only(sample, p)]
    findings = []

    def finding(title, level, evidence, explanation, next_step, search):
        findings.append(dict(title=title, level=level, evidence=evidence, explanation=explanation,
                             next_step=next_step, search=search))

    for target in dict.fromkeys(p.get('target') for p in probes):
        group = [p for p in probes if p.get('target', '') == target]
        direct = next((p for p in group if p.get('route') == 'no_explicit_proxy'), None)
        proxy = next((p for p in group if p.get('route') == 'explicit_proxy'), None)
        if direct and proxy and not direct.get('http_code') and proxy.get('http_code'):
            finding(PROBE_FINDING_TITLES[0], 'info' if trusted_system_probe(sample, proxy) else 'warn', target, '若 App 仍有故障，可核对它是否使用了已测试的代理。「未指定代理」仍可能经过 VPN/TUN。', '在发生故障的应用中检查代理支持和日志。', '应用不走系统代理 curl proxy 成功 应用超时')
    failed = [p for p in primary if p.get('status') == 'error']
    restricted = [p for p in primary if (p.get('http_code') or 0) >= 400]
    if failed:
        finding(PROBE_FINDING_TITLES[1], 'error', '；'.join(p.get('target', '') + ' / ' + p.get('label', p.get('route', '')) + '：' + p.get('detail', '')[:140] for p in failed), 'DNS、TCP、TLS、代理握手或超时都可能导致此结果。单个目标失败不能证明整台电脑断网。', '在浏览器打开本项列出的网址，再打开另一个常用网站。若只有一个打不开，核对该网址和代理规则；若都打不开，查看 Mac 的 Wi-Fi 或有线网络是否已连接。', 'macOS curl DNS TCP TLS timeout 排查')
    if restricted:
        finding(PROBE_FINDING_TITLES[2], 'warn', '；'.join(p.get('target', '') + ' HTTP ' + str(p['http_code']) for p in restricted), 'HTTP 401/403 可能涉及登录、访问策略或挑战；429 表示频率限制；5xx 可能是服务端或中间代理错误。它们都说明本次拿到了 HTTP 响应。', '结合目标页面和应用错误判断，避免只因状态码就更改 DNS 或关闭 TLS 校验。', 'HTTP 401 403 429 5xx 网络可达 应用失败')
    return findings


def collect(targets=None, extra_proxy='', include_logs=False):
    targets, extra_proxy = validate_targets(targets), validate_proxy(extra_proxy)
    started = time.monotonic()
    timestamp = datetime.now().astimezone().isoformat(timespec='seconds')
    commands = [
        _SYSTEM_PROXY,
        ('dns', '系统 DNS 解析器', ['/usr/sbin/scutil', '--dns']),
        ('nwi', '系统网络可达性与接口', ['/usr/sbin/scutil', '--nwi']),
        ('interfaces', '网络接口与地址', ['/sbin/ifconfig']),
        ('route4', 'IPv4 默认路由', ['/sbin/route', '-n', 'get', 'default']),
        ('route6', 'IPv6 默认路由', ['/sbin/route', '-n', 'get', '-inet6', 'default']),
        ('routes', '路由表', ['/usr/sbin/netstat', '-rn']),
        ('hardware', '硬件端口映射', ['/usr/sbin/networksetup', '-listallhardwareports']),
        ('services', '网络服务顺序', ['/usr/sbin/networksetup', '-listnetworkserviceorder']),
        ('vpn', '系统 VPN 连接列表', ['/usr/sbin/scutil', '--nc', 'list']),
        ('processes', '可见代理与 VPN 进程（仅名称）', ['/bin/ps', '-axo', 'pid=,comm=']),
        ('listeners', '当前用户可见 TCP 监听端口', ['/usr/sbin/lsof', '-nP', '-iTCP', '-sTCP:LISTEN', '-Fpcnt']),
        _TCP_LISTENERS,
    ]
    if include_logs:
        commands.append(('system_logs', '最近 5 分钟系统网络日志', ['/usr/bin/log', 'show', '--last', '5m', '--style', 'compact', '--predicate', 'process == "configd" OR process == "mDNSResponder" OR process == "neagent" OR process == "nesessionmanager"']))
    lookup_hosts = list(dict.fromkeys(urlsplit(target).hostname for target in targets))
    for host in lookup_hosts:
        commands.append(('dns_lookup_' + host, '系统域名解析：' + host, ['/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', host]))
    with ThreadPoolExecutor(max_workers=18) as pool:
        evidence = list(pool.map(lambda item: run_command(item, timeout=3 if item[0].startswith('dns_lookup_') else 5), commands))
    by_id = {e['id']: e for e in evidence}
    env_values = {k: clean_text(v) for k, v in os.environ.items() if k.lower() in PROXY_KEYS}
    evidence.append({'id': 'environment', 'label': '本工具进程继承的代理环境变量', 'command': '读取当前进程 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY 及小写形式', 'status': 'ok', 'output': json.dumps(env_values, ensure_ascii=False, indent=2), 'error': '', 'duration_ms': 0})
    fields = parse_proxy(by_id['proxy']['output'])
    route4 = parse_route(by_id['route4']['output'])
    route6 = parse_route(by_id['route6']['output'])
    dns_servers = re.findall(r'nameserver\[\d+\]\s*:\s*(\S+)', by_id['dns']['output'])
    dns_servers = list(dict.fromkeys(dns_servers))
    lookup_results = {host: parse_dns_lookup(by_id['dns_lookup_' + host]['output']) for host in lookup_hosts}
    vpn_services = parse_vpn_services(by_id['vpn']['output'])
    tunnel_interfaces = re.findall(r'^(utun\d+|tun\d+|tap\d+):', by_id['interfaces']['output'], re.M)
    main_interface = route4.get('interface', '')
    proxy_candidates, omitted = proxy_from_system(fields)
    # 每个网址最多比较一个代理。HTTP 和 HTTPS 可以配置不同端口。
    system_routes = {target: system_proxy_for_target(fields, target) if by_id['proxy']['status'] == 'ok' else ''
                     for target in targets}
    manual_differs = bool(extra_proxy and proxy_candidates and extra_proxy not in proxy_candidates)
    jobs = [(target, '', 'no_explicit_proxy') for target in targets]
    jobs += [(target, extra_proxy or address, 'explicit_proxy') for target, address in system_routes.items()
             if extra_proxy or address]
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda args: probe(*args), jobs))
    probes = [r[0] for r in results]
    for result, (target, address, _) in zip(probes, jobs):
        is_proxy = result.get('route') == 'explicit_proxy'
        result['proxy_source'] = ('manual' if extra_proxy else 'system') if is_proxy else 'none'
        result['proxy_address'] = address
        if is_proxy:
            result['system_proxy_for_target'] = address == system_routes[target]
            if manual_differs:
                result['proxy_differs_from_system'] = True
            result['label'] = '通过本机代理（' + ('手动填写' if extra_proxy else '系统设置') + '）' + address
    evidence.extend(r[1] for r in results)
    facts = []
    def fact(key, label, value, level, explanation):
        facts.append({'id': key, 'label': label, 'value': value, 'level': level, 'explanation': explanation})
    enabled = [name for name in ('HTTP', 'HTTPS', 'SOCKS') if fields.get(name + 'Enable') == '1']
    pac = fields.get('ProxyAutoConfigEnable') == '1' or fields.get('ProxyAutoDiscoveryEnable') == '1'
    fact('system_proxy', '系统代理', '、'.join(enabled) + (' / 自动代理 PAC' if pac else '') if enabled or pac else '未启用 HTTP / HTTPS / SOCKS' if by_id['proxy']['status'] == 'ok' else '未能读取', 'unknown' if by_id['proxy']['status'] != 'ok' or pac else 'ok', '系统代理让支持它的 App 通过代理服务器联网。部分 App 使用自己的代理设置；VPN/TUN 也可能继续转发网络流量。请在出问题的 App 和代理软件中分别核对设置。PAC 是自动选择代理的规则，本工具未执行这些规则。')
    fact('default_route', '默认路由接口', main_interface or '未获得 IPv4 默认路由', 'warn' if not main_interface else 'ok', '默认路由规定普通 IPv4 连接使用哪个网络接口。en0 等通常是网卡接口，utun 等是 VPN/TUN 虚拟接口。特定网站或 App 还可能使用单独的路由规则。')
    fact('tunnel', '隧道接口', (main_interface + '（默认路由）') if main_interface.startswith(('utun', 'tun', 'tap')) else (f'发现 {len(tunnel_interfaces)} 个隧道接口' if tunnel_interfaces else '未发现常见隧道接口'), 'ok' if main_interface.startswith(('utun', 'tun', 'tap')) else 'unknown', 'utun 是 macOS 的虚拟网络接口，VPN 或代理软件的 TUN 模式可能使用它。看到 utun 只能确认接口存在；要确认哪个 App 正在使用它，请查看 VPN 或代理软件的连接日志。')
    fact('dns', 'DNS 解析器', '、'.join(dns_servers) or '未获得', 'ok' if dns_servers else 'unknown', 'DNS 把域名转换为地址。此处列出 macOS 配置的 DNS 服务器。浏览器或代理软件可能另有 DNS 设置，查询结果可能不同。')
    for host in lookup_hosts:
        addresses = lookup_results[host]
        item = by_id['dns_lookup_' + host]
        complete = item['status'] == 'ok'
        fact('dns_lookup_' + host, '系统解析 · ' + host, '、'.join(addresses) if addresses else '本次未获得地址', 'ok' if addresses and complete else 'unknown', 'DNS 解析是把网址中的域名转换为 IP 地址。此处使用 macOS 的查询结果，也可能读到以前保存的缓存。代理软件可能返回 Fake-IP（虚拟 IP），例如 198.18.x.x。若一个域名查询失败，先核对拼写，再比较其他网站。' + (' 本次查询未完成，请在「原始信息」查看具体错误。' if not complete else ''))
    vpn_labels = {'Connected': '已连接', 'Disconnected': '未连接', 'Connecting': '连接中', 'Disconnecting': '断开中', 'Invalid': '无效'}
    vpn_display = '；'.join(service['name'] + ' · ' + vpn_labels.get(service['status'], service['status']) for service in vpn_services)
    fact('vpn_services', '系统 VPN 服务', vpn_display or ('未列出已注册服务' if by_id['vpn']['status'] == 'ok' else '未能读取'), 'ok' if by_id['vpn']['status'] == 'ok' else 'unknown', '这里列出 macOS 登记的 VPN 及连接状态。要查看代理软件的规则/全局模式、所选节点和网站使用的规则，请打开该软件；这些设置不会完整显示在系统 VPN 列表里。')
    fact('ipv6', 'IPv6 默认路由', route6.get('interface', '未获得'), 'ok' if route6.get('interface') else 'info' if by_id['route6'].get('returncode') == 0 or 'not in table' in by_id['route6'].get('error', '').lower() else 'unknown', '没有 IPv6 默认路由在 IPv4 网络中可能是正常情况，不能单独判定断网。')
    fact('environment', '终端代理变量', f'发现 {len(env_values)} 项' if env_values else '未设置终端代理变量', 'info' if not env_values else 'ok', 'HTTP_PROXY、HTTPS_PROXY 等环境变量可让终端程序使用代理。这里显示本工具启动时读到的变量；从 Finder 和终端启动可能不同。其他 App 是否使用代理，需要查看各自的设置。')
    processes = by_id['processes']
    process_index = processes.pop('_process_index', {})
    process_apps = {app for _, app in process_index.values() if app}
    system_extension_apps = processes.pop('_system_extension_apps', ())
    processes['output'] = '\n'.join(sorted({name for name, app in process_index.values() if app}))
    if not processes['output']:
        processes['output'] = '未在已读取进程中匹配到常见代理/VPN 名称。'
    visible_sockets = list(_lsof_listeners(by_id['listeners']['output']))
    listeners = {endpoint for endpoint, _, _, _ in visible_sockets}
    # 证据、历史记录和分享只保留地址；临时 PID 索引不进入 sample。
    by_id['listeners']['output'] = '\n'.join('n' + endpoint for endpoint in sorted(listeners))
    system_listeners = by_id['netstat_listeners']
    records = [*visible_sockets, *system_listeners.pop('_owners', ())]
    owners = _proxy_listener_owners(records, process_index,
                                    proxy_candidates if by_id['proxy']['status'] == 'ok' else [], extra_proxy)
    process_names = sorted(process_apps | {owner['app'] or owner['process'] for owner in owners})
    fact('proxy_apps', '可见代理 / VPN 进程', '、'.join(process_names) or '未确认', 'info' if process_names else 'unknown', '按可见进程及本机代理端口的监听记录识别软件。规则、节点与实际流量可在软件的连接日志中核对。')
    listeners.update(system_listeners['output'].splitlines())
    fact('listeners', 'TCP 监听端口', f'{len(listeners)} 个地址 / 端口', system_listeners['status'], '合并系统套接字表与当前用户可见的监听地址，同一地址和端口只计一次。监听服务可能属于代理或其他程序，请在代理软件中核对端口。')
    tested_addresses = list(dict.fromkeys(address for _, address, _ in jobs if address))
    fact('proxy_test', '指定本机代理测试', '、'.join(tested_addresses) or '未指定本机代理', 'ok' if tested_addresses else 'info', '默认按网址协议和绕过设置选择本机静态代理。手动填写的对照地址用于所有目标。远程代理、需要账号密码的代理及 PAC 自动规则不会自动测试。')
    interface_states, current_interface = {}, ''
    for line in by_id['interfaces']['output'].splitlines():
        match = re.match(r'^([A-Za-z0-9]+):', line)
        if match:
            current_interface = match.group(1)
            interface_states[current_interface] = []
        elif current_interface and re.match(r'^\s*(status:|inet |inet6 )', line):
            interface_states[current_interface].append(line.strip())
    findings = []
    def finding(title, level, evidence_text, explanation, next_step, search):
        findings.append({'title': title, 'level': level, 'evidence': evidence_text, 'explanation': explanation, 'next_step': next_step, 'search': search})
    if manual_differs:
        finding('手动对照代理与当前系统代理不同', 'warn',
                f'本轮使用 {extra_proxy}；系统启用的本机代理为 ' + '、'.join(proxy_candidates) + '。',
                '指定代理的探测结果只反映手动填写的地址。',
                '如需测试系统当前代理，请清空「对照代理」输入框后再次检查。', 'macOS 系统代理 手动对照代理')
    if main_interface.startswith(('utun', 'tun', 'tap')):
        finding('默认路由经过 VPN / TUN 隧道', 'info', 'IPv4 默认路由接口：' + main_interface, 'VPN/TUN 可以在系统代理开关关闭时继续接管网络。本工具无法仅凭接口名称确认具体代理程序、规则模式或出口节点。', '保留当前状态，查看正在运行的 VPN/代理应用中 TUN、增强模式和连接日志；把本报告一起提供给协助者。', 'macOS utun 默认路由 系统代理关闭 TUN 排查')
    if pac:
        finding('已启用自动代理（PAC），尚未测试具体规则', 'unknown', '系统启用了 PAC 或自动发现。', 'PAC 是自动选择代理的规则，同一个规则文件可以为不同网站选择不同代理。本工具读取了启用状态，未下载或运行规则文件。', '在系统网络设置或代理应用中查看自动代理来源；分享前检查 URL 中是否含私人参数。', 'macOS PAC 自动代理 不同网站 代理规则')
    if omitted:
        finding('部分系统代理未进行主动测试', 'unknown', '、'.join(omitted), '这些代理不是受支持的本机无凭据端口。系统配置已记录，主动测试已跳过。', '先确认代理服务器地址、协议和认证要求，不要把密码写入求助报告。', 'macOS 系统代理 HTTP SOCKS 认证 排查')
    unknown_evidence = [e for e in evidence if e['status'] != 'ok' and e['id'] not in ('route6',) and not e['id'].startswith('probe_')]
    if unknown_evidence:
        finding('有本地信息未能完整读取', 'unknown', '、'.join(e['label'] for e in unknown_evidence), '权限、命令超时或系统版本差异可能限制采集。未读到的内容保留为未知，不补猜测结果。', '打开原始检查信息，找到上方列出的项目并查看错误原文。图形界面点击「原始信息」；终端界面按 2。', 'macOS 网络诊断 permission denied scutil lsof')
    sample = {'timestamp': timestamp, 'duration_ms': round((time.monotonic() - started) * 1000), 'facts': facts, 'probes': probes, 'findings': findings, 'evidence': evidence,
            'fingerprint': {'系统代理': fields, 'IPv4 默认路由': route4, 'IPv6 默认路由': route6, 'DNS 解析器': dns_servers, '目标系统解析': lookup_results, '系统 VPN 服务': vpn_services, '隧道接口': tunnel_interfaces, '接口连接状态': interface_states, '可见代理进程': sorted(set(process_names)), 'TCP 监听地址': sorted(listeners), '本进程代理变量': env_values, '探测状态': {p['target'] + '|' + p['route']: str(p['http_code']) + ':' + p['status'] + ':' + str(p.get('returncode', '')) for p in probes}}}

    findings.extend(probe_findings(sample))
    from .proxy_runtime import collect_proxy_runtime
    sample['proxy_runtime'] = collect_proxy_runtime(
        process_apps=process_apps if processes['status'] == 'ok' or process_apps else None,
        system_extension_apps=system_extension_apps,
        listener_owners=owners)
    sample['fingerprint']['代理软件模式与策略组'] = [{'app': c['app'], 'status': c['status'], 'mode': c.get('mode', ''), 'groups': sorted(c.get('groups', []), key=lambda g: g['name'])} for c in sample['proxy_runtime']['clients']]
    sample['duration_ms'] = round((time.monotonic() - started) * 1000)
    from .diagnosis import assess
    sample['assessment'] = assess(sample)
    sample['summary'] = {key: sample['assessment'][key] for key in ('title', 'level')}
    sample['summary']['detail'] = sample['assessment']['explanation']
    return sample


def collect_reproduction(target, phase, references=()):
    """只取路由、解析器和两站的实际响应，不读取进程、日志或代理控制器。"""
    timestamp = datetime.now().astimezone().isoformat(timespec='milliseconds')
    targets = ([target] if target else []) + list(references)
    commands = [
        _SYSTEM_PROXY,
        ('dns', '系统 DNS 解析器', ['/usr/sbin/scutil', '--dns']),
        ('route4', 'IPv4 默认路由', ['/sbin/route', '-n', 'get', 'default']),
        ('route6', 'IPv6 默认路由', ['/sbin/route', '-n', 'get', '-inet6', 'default']),
    ]
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = pool.map(lambda item: run_command(item, timeout=1), commands)
        outputs = {ev['id']: ev['output'] for ev in results if ev['status'] == 'ok'}
        fingerprint = {}
        fields = parse_proxy(outputs.get('proxy', ''))
        if 'proxy' in outputs:
            # PAC 地址、用户和绕过域名仅用于本轮判断，不落盘。
            fingerprint['系统代理'] = {k: v for k, v in fields.items()
                                     if k.endswith(('Enable', 'Port', 'Proxy'))}
        for key, title in [('route4', 'IPv4 默认路由'), ('route6', 'IPv6 默认路由')]:
            if key in outputs:
                fingerprint[title] = parse_route(outputs[key])
        if 'dns' in outputs:
            fingerprint['DNS 解析器'] = list(dict.fromkeys(
                re.findall(r'nameserver\[\d+\]\s*:\s*(\S+)', outputs['dns'])))

        jobs = [(url, system_proxy_for_target(fields, url)) for url in targets]
        if target and jobs[0][1]:
            jobs.insert(1, (target, ''))

        def check(job):
            url, address = job
            route = 'explicit_proxy' if address else 'no_explicit_proxy'
            result, _ = probe(url, address, route)
            result.update(role='target' if url == target else 'reference',
                          proxy_source='system' if address else 'none',
                          proxy_address=address, system_proxy_for_target=bool(address))
            return result

        probes = list(pool.map(check, jobs))
    unavailable = [key for key, _, _ in commands if key not in outputs]
    return dict(timestamp=timestamp, phase=phase, probes=probes, fingerprint=fingerprint,
                unavailable=unavailable)
