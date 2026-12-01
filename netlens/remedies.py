"""从已保存的采样生成手动修复建议；本模块不运行命令。"""
import ipaddress
import re
from urllib.parse import urlsplit

from .collector import validate_proxy
from .diagnosis import comparison_only, probe_outcome, tested_proxy_address, trusted_system_probe


def _command(cmd, note, admin=False):
    return dict(cmd=cmd, needs_admin=admin, note=note)


_SERVICE = '先用 networksetup -listallnetworkservices 查服务名，将 Wi-Fi 替换为实际名称。'
_INTERFACE = '先用 networksetup -listallhardwareports 核对 Wi-Fi 设备名，en0 可能不同。'
_WIFI_POWER = _command('networksetup -setairportpower en0 off && networksetup -setairportpower en0 on',
                       _INTERFACE + '无线连接会短暂中断。', True)
_WIFI_GUI = '系统设置 → Wi-Fi → 关闭 Wi-Fi 后重新打开。'


def _loopback(host):
    if not isinstance(host, str):
        return False
    if host.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host.strip('[]')).is_loopback
    except ValueError:
        return False


def _local_port(address):
    if not isinstance(address, str):
        return None
    try:
        parsed = urlsplit(address if '://' in address else '//' + address)
        return parsed.port if _loopback(parsed.hostname) else None
    except ValueError:
        return None


def _command_address(address):
    """旧记录中的地址用于命令前，重新验证协议并仅保留回环主机和端口。"""
    try:
        parsed = urlsplit(validate_proxy(address))
        host = parsed.hostname
        if not host or '%' in host:
            return ''
        host = f'[{host}]' if ':' in host else host
        return f'{parsed.scheme}://{host}:{parsed.port}'
    except (ValueError, TypeError):
        return ''


def _responding_proxy_ports(probes, test_address):
    """返回收到过 HTTP 响应的本机端口；旧记录端口不明时返回 None。"""
    ports = set()
    for probe in probes:
        if probe.get('route') != 'explicit_proxy' or int(probe.get('http_code') or 0) <= 0:
            continue
        port = _local_port(tested_proxy_address(probe, test_address))
        if not port:
            return None
        ports.add(port)
    return ports


def _listener_ports(addresses):
    if not isinstance(addresses, list):
        return None
    ports = set()
    for address in addresses:
        match = re.search(r':([0-9]{1,5})$', address) if isinstance(address, str) else None
        if not match or not 0 < int(match[1]) <= 65535:
            return None
        ports.add(int(match[1]))
    return ports


def remedies(sample, session=None):
    fingerprint = sample.get('fingerprint')
    if not isinstance(fingerprint, dict):
        fingerprint = {}
    evidence = sample.get('evidence') or []
    by_id = {item.get('id'): item for item in evidence}
    facts = {item.get('id'): item for item in sample.get('facts') or []}

    def read_ok(key):
        # Older recordings may only contain the parsed fingerprint.
        return key not in by_id or by_id[key].get('status') == 'ok'

    result = []

    def add(id, title, observed, steps, commands, risk, undo, verify, impact):
        result.append(dict(id=id, title=title, evidence=observed, gui_steps=steps,
                           commands=commands, risk=risk, undo=undo, verify=verify, explanation=impact))

    probes = sample.get('probes') or []
    test_address = facts.get('proxy_test', {}).get('value')
    ports = _listener_ports(fingerprint.get('TCP 监听地址'))
    responding = _responding_proxy_ports(probes, test_address)
    listener_source = 'netstat_listeners' if 'netstat_listeners' in by_id else 'listeners'
    if not read_ok(listener_source) or facts.get('listeners', {}).get('level') == 'unknown':
        ports = None
    proxy = fingerprint.get('系统代理')
    if not isinstance(proxy, dict):
        proxy = {}
    stale = []
    commands = []
    for protocol, option in [('HTTP', 'webproxy'), ('HTTPS', 'securewebproxy'), ('SOCKS', 'socksfirewallproxy')]:
        raw = str(proxy.get(protocol + 'Port', ''))
        if (ports is not None and read_ok('proxy') and str(proxy.get(protocol + 'Enable')) == '1'
                and _loopback(proxy.get(protocol + 'Proxy')) and re.fullmatch(r'[0-9]{1,5}', raw)
                and 0 < int(raw) <= 65535 and int(raw) not in ports
                and responding is not None and int(raw) not in responding):
            stale.append(f'{protocol} 本机端口 {raw}')
            commands.append(_command(f'networksetup -set{option}state "Wi-Fi" off',
                                     _SERVICE + f'这会关闭该服务的 {protocol} 代理。', True))
    if stale:
        add('stale_system_proxy', '关闭残留的本机系统代理',
            '系统代理已启用，监听列表中未找到' + '、'.join(stale) + '，本轮也未记录到这些端口返回的 HTTP 响应。',
            ['系统设置 → 网络 → 当前网络服务 → 详细信息 → 代理，记录原设置，再关闭上述代理开关。'],
            commands, '中', '重新打开代理软件让它重新设置，或手动恢复原开关。',
            '再次检查时，相应系统代理已关闭，或重新启动的代理已监听对应端口。',
            '依赖系统代理的应用将改走原网络路径，部分网站可能暂时不可访问。')

    route = fingerprint.get('IPv4 默认路由')
    interface = route.get('interface', '') if isinstance(route, dict) else None
    processes = fingerprint.get('可见代理进程')
    http_reply = any(p.get('http_code') for p in probes)
    working_targets = set()
    failures = {}
    direct_dns = set()
    pairs = {}
    for probe in probes:
        target = probe.get('target')
        if not target:
            continue
        category, reachable = probe_outcome(probe, evidence)
        pairs.setdefault(target, {})[probe.get('route')] = (category, reachable, probe)
        if reachable and category != '407':
            working_targets.add(target)
        if not reachable and not comparison_only(sample, probe):
            failures.setdefault(category, set()).add(target)
            if category == 'dns' and probe.get('route') == 'no_explicit_proxy':
                direct_dns.add(target)

    # 单站受限、不同路径获得的 HTTP 错误、单个 VPN 接口都不足以推断整机断网。
    direct_hosts = set()
    for target, routes in pairs.items():
        if 'no_explicit_proxy' in routes:
            try:
                host = urlsplit(target).hostname
            except ValueError:
                continue
            if host:
                direct_hosts.add(host)
    connect_errors = {'tcp', 'timeout'}
    direct_tcp = (len(direct_hosts) >= 2 and not http_reply
                  and all('no_explicit_proxy' in routes for routes in pairs.values())
                  and all(category in connect_errors for routes in pairs.values() for category, _, _ in routes.values()))
    tunnel_default = isinstance(interface, str) and re.fullmatch(r'(?:utun|tun|tap)\d+', interface)
    if (direct_tcp and tunnel_default
            and isinstance(processes, list) and not processes and read_ok('route4') and read_ok('processes')):
        add('tunnel_route', '核对 VPN 隧道并重新连接',
            f'多个网站连接失败，IPv4 默认路由经过 {interface}，进程列表未匹配到常见 VPN 或代理软件。',
            ['在 VPN 或代理软件中断开连接，退出并重新打开软件。连接仍异常时再重连 Wi-Fi。', _WIFI_GUI],
            [_WIFI_POWER.copy()], '中', '重新连接原 Wi-Fi，按原设置连接 VPN 或开启隧道模式。',
            '断开隧道后再次检查，默认路由应回到物理网卡；重新连接后再验证原网址。',
            '重连会中断当前会话；其他 VPN 软件也可能合法使用该隧道。')

    if failures.keys() == {'dns'} and direct_dns - working_targets and working_targets - direct_dns:
        add('dns_failure', '刷新 DNS 缓存并验证解析',
            '失败项均为 DNS 解析失败，同轮有其他网址可达。',
            ['系统设置 → 网络 → 当前网络服务 → 详细信息 → DNS，记录当前设置；刷新缓存无效时再临时更换解析器。'],
            [_command('sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder', '清除系统缓存后，应用将重新查询域名。', True),
             _command('networksetup -setdnsservers Wi-Fi 223.5.5.5 119.29.29.29', _SERVICE + '该服务的域名查询将发往这两个公共解析器。', True)],
            '中', '原为自动 DNS 时运行 networksetup -setdnsservers Wi-Fi empty；原有手动 DNS 时按记录填回原地址和顺序。',
            '再次检查相同网址，DNS 错误消失且获得可达响应。', '公共 DNS 可能无法解析单位内网域名。')

    route_record = by_id.get('route4', {})
    # A failed command, truncated output, or an absent fingerprint alone cannot establish a missing route.
    missing_route = (interface == ''
                     and 'not in table' in route_record.get('error', '').lower())
    if (direct_tcp and not tunnel_default) or (missing_route and not http_reply):
        add('renew_network', '检查当前网络连接与 DHCP 租约',
            '路由查询明确报告没有 IPv4 默认路由。' if missing_route else '所有网址在未指定代理时均连接失败或超时。',
            ['若正在使用无线网络：' + _WIFI_GUI, '系统设置 → 网络 → 当前网络服务 → 详细信息 → TCP/IP。使用 DHCP 时才续租。',
             '在浏览器打开 http://captive.apple.com，检查是否出现当前网络的登录页。'],
            [_command('sudo ipconfig set en0 DHCP', _INTERFACE + '仅在该接口原本使用 DHCP 时执行。', True)],
            '中', '重新连回原 Wi-Fi；若曾手动设置 IP，则按原记录恢复地址、网关和子网掩码。',
            '再次检查时出现 IPv4 默认路由，原先超时或连接失败的网址恢复可达。',
            '续租期间连接会短暂中断，分配到的局域网地址可能变化。')

    failed_proxies = []
    working_proxies = []
    complete = {'ok', 'redirect', 'size_limit'}
    for routes in pairs.values():
        if 'explicit_proxy' not in routes or 'no_explicit_proxy' not in routes:
            continue
        pc, _, proxy_probe = routes['explicit_proxy']
        dc, _, direct_probe = routes['no_explicit_proxy']
        # 访问限制或服务端报错说明已经得到回应，不能据此推荐切换代理。
        if dc in complete and not proxy_probe.get('http_code'):
            failed_proxies.append(proxy_probe)
        if pc in complete and not direct_probe.get('http_code'):
            working_proxies.append(proxy_probe)
    if failed_proxies:
        steps = ['代理软件 → 网络或连接 → 核对本机监听地址、端口和协议，再查同一时间的连接日志。']
        if any(trusted_system_probe(sample, p) for p in failed_proxies):
            steps.append('系统设置 → 网络 → 当前网络服务 → 详细信息 → 代理，核对启用的地址和端口；连接日志指向节点失败时再切换节点复测。')
        else:
            steps.append('在当前检查页恢复自动跟随系统代理，重新检查同一网址，再比较所选对照端口的结果。')
        add('proxy_path_failure', '核对失败的代理路径', '同一网址未指定代理时收到网站响应，指定本机代理时未收到 HTTP 响应。',
            steps, [], '低', '如曾切换对照代理或节点，恢复原选择。', '再次通过相同代理请求该网址，应收到网站响应。',
            '核对设置和日志只会读取配置。切换节点会影响共用该节点的应用。')
    if working_proxies:
        system = all(trusted_system_probe(sample, p) for p in working_proxies)
        source = '系统代理' if system else '本轮指定的本机代理'
        steps = (['如果 App 仍有故障，打开 App → 网络或代理设置，选择「使用系统代理」，再重试原操作。']
                 if system else ['如果 App 仍有故障，打开 App → 网络或代理设置，核对它是否使用本轮测试的代理协议、地址和端口。'])
        commands = []
        if not system:
            # 每种目标协议只在端点唯一时给出可复制的终端命令。
            endpoints = {}
            for p in working_proxies:
                protocol = p['target'].partition('://')[0].lower()
                address = _command_address(tested_proxy_address(p, test_address))
                endpoints.setdefault(protocol, set()).add(address)
            for protocol, values in sorted(endpoints.items()):
                if protocol not in ('http', 'https') or len(values) != 1 or '' in values:
                    continue
                address, = values
                steps.append(f'访问 {protocol.upper()} 网址时，可在支持自定义代理的 App 内试用 {address}。')
                commands.append(_command(f'export {protocol}_proxy="{address}"',
                                         '仅在需要的终端窗口中试用。只影响读取该变量的后续命令。'))
        add('direct_path_failure', '若 App 仍无法访问，核对它使用的代理',
            f'同一网址经{source}已有响应，未指定代理时未收到 HTTP 响应。',
            steps, commands, '低', '恢复 App 原代理设置。若临时设置了终端变量，关闭该终端窗口即可。',
            '回到故障 App 重试原操作，观察能否访问。', 'App 已能使用时无需调整。单个 App 的代理设置只影响该应用。')

    if failures.get('certificate', set()) - working_targets:
        add('check_clock', '核对证书有效期和系统时间', '本轮连接在证书校验时失败，同一网址未在其他路径验证成功。',
            ['系统设置 → 通用 → 日期与时间 → 对照当前日期、时间与时区。仅在显示有误时启用自动设置。'],
            [_command('sudo sntp -sS time.apple.com', '仅在确认本机时间有误时校时。需要能连接时间服务器。', True)],
            '低', '在日期与时间中恢复原来的自动设置或时间服务器。', '再次检查时，TLS 或证书错误消失。',
            '系统时间偏差会影响证书有效期判断。时间正确而错误仍存在时，应继续检查证书链。')

    stale_vars = []
    environment = fingerprint.get('本进程代理变量')
    if ports is not None and responding is not None and isinstance(environment, dict) and read_ok('environment'):
        for name, value in environment.items():
            if isinstance(name, str) and name.lower() in ('http_proxy', 'https_proxy', 'all_proxy') and isinstance(value, str):
                port = _local_port(value)
                if port and port not in ports and port not in responding:
                    stale_vars.append(name)
    if stale_vars:
        add('stale_proxy_env', '清除终端中失效的本机代理变量',
            '本进程继承的 ' + '、'.join(sorted(stale_vars)) + ' 指向监听表中缺失、本轮也未收到响应的本机端口。',
            ['在终端检查 ~/.zshrc 中设置代理变量的行，记录原值；若每次启动都指向旧端口，可注释对应行。'],
            [_command('unset ' + ' '.join(sorted(stale_vars)),
                      '先记录原值。此命令只清除指向上述端口的变量，已经运行的应用保留原环境。')],
            '低', '在当前终端恢复原变量值；若改过 ~/.zshrc，恢复原行并重新打开终端。',
            '从同一终端重新启动本工具再检查，应不再看到指向失效端口的变量。',
            '依赖这些变量的终端程序将改用其他代理设置或直接连接。')

    if session and session.get('pattern') == 'intermittent' and any(
            change.startswith(('策略组', '节点'))
            for trigger in session.get('triggers', []) for change in trigger.get('changes', [])):
        add('pin_proxy_node', '固定代理节点后继续观察', '会话中出现间歇性失败，失败开始时同时记录到策略组或节点变化。',
            ['代理软件 → 策略组 → 记录原设置，改用手动选择并固定一个节点，暂停自动测速、故障切换或负载均衡。'],
            [], '低', '恢复原策略组及其 url-test、fallback 或 load-balance 选择。',
            '继续观察至少三轮，比较固定节点前后是否仍发生间歇性失败。',
            '固定节点期间不会自动切换到备用节点。两件事同时发生只能作为验证线索。')
    return result
