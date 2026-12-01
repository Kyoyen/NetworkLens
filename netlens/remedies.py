"""从已保存的采样生成手动修复建议；本模块不运行命令。"""
import ipaddress
import re
from urllib.parse import urlsplit

from .diagnosis import probe_outcome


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


def _responding_proxy_ports(probes, test_address):
    """返回收到过 HTTP 响应的本机端口；旧记录端口不明时返回 None。"""
    ports = set()
    for probe in probes:
        if probe.get('route') != 'explicit_proxy' or int(probe.get('http_code') or 0) <= 0:
            continue
        address = probe.get('proxy_address')
        if not address:
            label = probe.get('label')
            match = re.fullmatch(r'(?:指定本机代理 |通过本机代理（(?:手动填写|系统设置)）)(\S+)', label) if isinstance(label, str) else None
            address = match[1] if match else test_address
        port = _local_port(address)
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

    ports = _listener_ports(fingerprint.get('TCP 监听地址'))
    responding = _responding_proxy_ports(sample.get('probes') or [], facts.get('proxy_test', {}).get('value'))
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
    if (isinstance(interface, str) and re.fullmatch(r'(?:utun|tun|tap)\d+', interface)
            and isinstance(processes, list) and not processes and read_ok('route4') and read_ok('processes')):
        add('tunnel_route', '重新连接可能残留的 VPN 隧道',
            f'IPv4 默认路由经过 {interface}，进程列表中未匹配到常见代理或 VPN 软件。',
            ['在 VPN 或代理软件中断开连接，退出并重新打开软件。连接仍异常时再重连 Wi-Fi。', _WIFI_GUI],
            [_WIFI_POWER.copy()], '中', '重新连接原 Wi-Fi，按原设置连接 VPN 或开启隧道模式。',
            '断开隧道后再次检查，默认路由应回到物理网卡；重新连接后再验证原网址。',
            '重连会中断当前会话；其他 VPN 软件也可能合法使用该隧道。')

    failures = {}
    reachable_targets = set()
    pairs = {}
    for probe in sample.get('probes') or []:
        target = probe.get('target')
        if not target:
            continue
        category, reachable = probe_outcome(probe, evidence)
        pairs.setdefault(target, {})[probe.get('route')] = (category, reachable)
        if reachable:
            reachable_targets.add(target)
        else:
            failures.setdefault(category, set()).add(target)

    if failures.keys() == {'dns'} and reachable_targets - failures['dns']:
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
    direct_tcp = pairs and not reachable_targets and all(routes.get('no_explicit_proxy', (None,))[0] in ('tcp', 'timeout')
                               for routes in pairs.values())
    if direct_tcp or missing_route:
        add('renew_network', '重新连接 Wi-Fi 并续租 DHCP',
            '路由查询明确报告没有 IPv4 默认路由。' if missing_route else '所有网址在未指定代理时均连接失败或超时。',
            [_WIFI_GUI, '系统设置 → 网络 → Wi-Fi → 详细信息 → TCP/IP → 续租 DHCP 租约。',
             '在浏览器打开 http://captive.apple.com，检查是否出现当前网络的登录页。'],
            [_command('sudo ipconfig set en0 DHCP', _INTERFACE + '仅在该接口原本使用 DHCP 时执行。', True)],
            '中', '重新连回原 Wi-Fi；若曾手动设置 IP，则按原记录恢复地址、网关和子网掩码。',
            '再次检查时出现 IPv4 默认路由，原先超时或连接失败的网址恢复可达。',
            '续租期间连接会短暂中断，分配到的局域网地址可能变化。')

    directions = set()
    for routes in pairs.values():
        if 'explicit_proxy' in routes and 'no_explicit_proxy' in routes:
            directions.add((routes['explicit_proxy'][1], routes['no_explicit_proxy'][1]))
    if (False, True) in directions:
        add('proxy_path_failure', '检查代理节点和规则模式', '同一网址未指定代理时可达，指定本机代理时失败。',
            ['代理软件 → 节点或策略组 → 记录原节点，再切换节点复测；也可单独切换规则模式后复测。',
             '系统设置 → 网络 → 当前网络服务 → 详细信息 → 代理，记录原开关，临时关闭系统代理后验证原应用。'],
            [], '中', '恢复原节点、规则模式和系统代理开关。', '指定本机代理后同一网址也能收到可达响应。',
            '切换节点或关闭代理可能改变其他应用的出口，现有连接可能中断。')
    if (True, False) in directions:
        add('direct_path_failure', '让故障应用使用已验证的代理路径', '同一网址指定本机代理时可达，未指定时失败。',
            ['应用 → 网络或代理设置 → 有 HTTP 监听时，填入 http://127.0.0.1:<端口>，端口以代理软件显示为准。',
             '应用无法单独设代理时，可在代理软件中启用 TUN 或增强模式后复测。'],
            [_command('export https_proxy="http://127.0.0.1:<端口>"',
                      '将 <端口> 替换为代理软件的 HTTP 端口；仅影响当前终端及随后启动的程序。')],
            '中', '恢复应用代理和隧道模式原设置；终端恢复原变量值，原来未设置时执行 unset https_proxy。',
            '按新设置重新启动故障应用并重做原操作，指定代理路径的探测应继续可达。',
            '两条路径的差异提示可试用代理；开启 TUN 还会改变其他应用的路由。')

    if failures.keys() & {'tls', 'certificate'}:
        add('check_clock', '校对系统时间后重试安全连接', '本轮出现 TLS 握手或证书校验失败。',
            ['系统设置 → 通用 → 日期与时间 → 核对时区并启用自动设置。'],
            [_command('sudo sntp -sS time.apple.com', '需要能连接时间服务器；校时可能改变系统时间。', True)],
            '低', '在日期与时间中恢复原来的自动设置或时间服务器。', '再次检查时，TLS 或证书错误消失。',
            '系统时间偏差会影响证书有效期判断。时间正确而错误仍存在时，应继续检查证书链。')

    stale_vars = []
    environment = fingerprint.get('本进程代理变量')
    if ports is not None and isinstance(environment, dict) and read_ok('environment'):
        for name, value in environment.items():
            if isinstance(name, str) and name.lower() in ('http_proxy', 'https_proxy', 'all_proxy') and isinstance(value, str):
                port = _local_port(value)
                if port and port not in ports:
                    stale_vars.append(name)
    if stale_vars:
        add('stale_proxy_env', '清除终端中失效的本机代理变量',
            '本进程继承的 ' + '、'.join(sorted(stale_vars)) + ' 指向未在当前用户监听列表中出现的本机端口。',
            ['在终端检查 ~/.zshrc 中设置代理变量的行，记录原值；若每次启动都指向旧端口，可注释对应行。'],
            [_command('unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY',
                      '先记录原值。当前终端会清除所列变量，已经运行的应用保留原环境。')],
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
