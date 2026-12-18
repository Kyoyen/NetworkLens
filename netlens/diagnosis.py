"""Evidence-based explanations and reversible next steps; no network mutations."""
from bisect import bisect_right
from collections import Counter, defaultdict
from datetime import datetime
import re
from urllib.parse import urlsplit

SCOPE = ('读取这台 Mac 的 Wi‑Fi/有线接口、路由、DNS、系统代理和 VPN 设置，再用 curl 在每条受测路径上向所选网址发送一次不带账号信息的 GET 请求。'
         '每次连接最多等待 3 秒，整个请求最多 6 秒，下载内容上限为 1 MiB（约 1 MB）。'
         '不携带浏览器登录状态，不自动访问跳转后的网址，也不加载网页引用的图片和脚本。'
         '未单独指定代理时仍可能经过 VPN / TUN。App 登录、聊天、上传和视频通话需回到相应 App 检查。')


def _code(probe, evidence):
    if 'returncode' in probe:
        return probe['returncode']
    item = next((e for e in evidence if e.get('id') == 'probe_' + probe.get('route', '') + '_' + probe.get('target', '')), {})
    if 'returncode' in item:
        return item['returncode']
    # Old successful samples did not persist the code on the probe itself.
    return 0 if probe.get('status') == 'ok' else None


def _host(probe):
    try:
        return urlsplit(probe.get('target', '')).hostname or '未知域名'
    except ValueError:
        return '未知域名'


def _category(probe, code):
    http = int(probe.get('http_code') or 0)
    if http:
        if http in (401, 403, 407, 429):
            return str(http)
        if http >= 500:
            return 'server'
        if http >= 400:
            return 'http_error'
        if code == 63:
            return 'size_limit'
        if code == 28:
            return 'body_timeout'
        if code not in (0, None):
            return 'body_error'
        if code is None:
            return 'body_unknown'
        if 300 <= http < 400:
            return 'redirect'
        return 'ok'
    return {5: 'proxy_dns', 6: 'dns', 7: 'tcp', 28: 'timeout', 35: 'tls', 60: 'certificate',
            97: 'proxy_handshake', 52: 'empty', 56: 'receive', 63: 'limit_unknown'}.get(code, 'unknown')


# Each recipe separates an observed failure from its explanation and next action.
RECIPES = {
    'body_timeout': ('已连接到网站，但网页内容未在 6 秒内下载完', 'warn',
        '工具已取得 HTTP 状态码，随后在下载内容时超时。网页较大、下载速度慢或传输中断都可能出现这个结果。先用浏览器检查实际打开情况。',
        [('在浏览器打开本条结果中的网址，观察页面能否正常显示。', '页面能打开：回到故障 App 重做原操作；页面持续加载：记下等待时长，再点「再次检查」比较结果。'),
         ('若网页或 App 时好时坏，打开侧栏「持续观察」，开始观察并记录每次卡顿、断连和恢复的时间。', '如果同一时间多个网址都失败，先检查本机联网状态；只有这个网址反复超时，继续检查该网站和代理软件的连接记录。')], '超时'),
    'size_limit': ('已连接到网站，下载量达到工具的 1 MiB 上限', 'warn',
        'curl 错误码 63 表示文件超过工具设定的下载量。本轮检查主动停止下载，未测完全部内容。',
        [('在浏览器打开本条结果中的网址，再完成原先失败的操作。', '网页和操作正常：无需因这条限制提示修改网络；操作仍失败：记下 App 的错误文字，再按实际报错排查。')], '检查范围'),
    'redirect': ('网站要求跳转，跳转后的网页尚未检查', 'warn',
        'HTTP 3xx 表示服务器要求访问另一个网址。本工具没有跟随跳转，因此当前结果只包含跳转通知。',
        [('在浏览器打开本条结果中的网址，查看最后显示的网址和页面。', '进入预期网页：继续重做失败的操作；进入酒店、校园网或公司登录页：先按该网络的正常流程登录。'),
         ('若要检查跳转后的公开网页，打开「检查设置」，用最终网址替换原网址，再点「再次检查」。', '下次会直接检查新网址。网址中的问号参数可能包含登录信息，填写前应去掉。')], '网页跳转'),
    '401': ('网站要求登录或身份认证（HTTP 401）', 'warn',
        '服务器拒绝了本次未登录的请求。本工具不会使用浏览器中已经登录的账号。',
        [('在浏览器打开本条结果中的网址，查看登录提示；已登录时直接重做原操作。', '登录后可用：本次 401 来自工具没有登录；登录仍失败：按页面显示的账号、密码或权限错误处理。')], '登录'),
    '403': ('访问被拒绝（HTTP 403）', 'warn',
        '网站或中间代理拒绝提供内容。常见情况包括账号权限、访问地区限制，以及网站拒绝 curl 这类自动请求。',
        [('在浏览器打开本条结果中的网址，读取拒绝访问的提示。', '浏览器正常：网站可能只拒绝工具请求；浏览器也显示 403：按页面说明检查账号权限或访问限制。'),
         ('若网页能打开，但某个 App 仍报错，记录该 App 的完整错误文字。', '网页与 App 的访问设置可能不同。下一步查看 App 的网络/代理设置，不必仅因 403 修改系统 DNS。')], '403'),
    '407': ('代理服务器要求登录（HTTP 407）', 'warn',
        '请求被代理服务器要求认证，目标网站还没有检查成功。',
        [('打开正在使用的代理软件，查看登录状态和认证错误。', '显示未登录或认证过期：使用代理软件自己的登录入口；登录正常仍报 407：核对代理软件提供的使用说明。')], '代理'),
    '429': ('请求过于频繁（HTTP 429）', 'warn',
        '网站限制了这次访问的频率。继续反复点击检查可能再次触发限制。',
        [('暂停再次检查和持续观察，按网站或 App 提示的时间等待后再试。', '稍后可用：符合临时限流的情况；持续报 429：查看账号额度、套餐限制或服务状态公告。')], '429'),
    'server': ('网站或代理服务器报错（HTTP 5xx）', 'warn',
        '5xx 是服务器错误状态码。错误可能由网站服务器返回，也可能由转发请求的代理返回。',
        [('在浏览器打开本条结果中的网址，同时查看本轮其他网址是否通过检查。', '只有这个网站报 5xx：查看该网站的服务状态公告；多个网站同时报错：继续检查本机网络和代理软件。'),
         ('如果同一网址只有「本机代理」这一项报错，打开代理软件查看该网址的连接记录。', '记录中出现转发失败或节点错误时，按代理软件的错误说明处理。')], '服务端错误'),
    'http_error': ('网址返回 HTTP 错误状态码', 'warn',
        '服务器已经收到请求，但没有正常提供所需内容。具体原因需要看本条结果中的状态码；例如 HTTP 404 通常表示该地址的内容不存在。',
        [('在浏览器打开本条结果中的完整网址，核对域名和斜杠后的页面地址。', '网址拼写错误：在「检查设置」中改正；网址正确：根据网页上的错误说明处理。')], 'HTTP 状态码'),
    'dns': ('域名解析失败（DNS）', 'error',
        '电脑需要先把网站域名换成 IP 地址，才能连接网站。本次 curl 没有查到可用地址，错误码为 6。',
        [('核对本条结果中的域名是否拼写正确，再用浏览器分别打开这个网址和一个平时常用的网站。', '只有这个域名打不开：先核对域名和网站是否仍可用；其他网站也打不开：查看「系统设置 → 网络」中的连接状态。'),
         ('正在使用代理时，打开代理软件的日志，查找这个域名附近的 DNS 或解析错误。', '代理软件出现解析错误：按该软件的 DNS 说明排查；浏览器正常：继续查看故障 App 是否使用了自己的 DNS 或代理设置。')], 'DNS'),
    'proxy_dns': ('代理服务器地址解析失败（DNS）', 'error',
        'curl 无法把代理服务器名称转换成地址，错误码为 5。请求还没有到达目标网站。',
        [('打开「检查设置」，核对「本机代理地址」；不知道端口时清空该项，再次检查。', '清空后可以检查：问题与手填代理地址有关。需要代理对照时，从代理软件设置中复制正确的本机地址和端口。')], '代理'),
    'tcp': ('连接失败（TCP）', 'error',
        'curl 未能连接到目标网站或所指定的代理端口，错误码为 7。常见原因包括端口未开启、拒绝连接或网络无法到达目标。',
        [('失败项标注「本机代理」时，打开代理软件，确认软件正在运行，再对照其 HTTP 或 SOCKS 端口与「检查设置」中的地址。', '端口或协议填错：改正后再次检查；本机代理项失败、未指定代理项成功：优先处理代理软件的监听设置。'),
         ('若未指定代理的检查也失败，用浏览器打开同一网址和另一个常用网站。', '只有该网址失败：查看该服务是否可用；两个网站都失败：检查 Wi‑Fi 是否连接、网线是否插好，以及当前网络是否要求登录。')], '连接失败'),
    'timeout': ('请求超时（curl 28）', 'error',
        '工具未在时限内取得 HTTP 状态码：建立连接最多等待 3 秒，整个请求最多 6 秒。可能耗时的步骤包括域名解析、建立连接、TLS 握手和等待服务器发送内容。',
        [('在浏览器打开本条结果中的网址，观察能否在稍后显示页面，或是否出现具体错误。', '稍后能打开：继续验证原来失败的操作；一直打不开：查看其他检查网址是否也超时。'),
         ('问题偶尔出现时，打开侧栏「持续观察」并开始观察，在故障发生时填写现象。', '同一时间多个网站超时：先检查本机网络和代理连接；只有一个网站超时：优先检查该网站及其代理规则。')], '超时'),
    'tls': ('安全连接握手失败（TLS）', 'error',
        'TLS 握手用于协商加密连接。本次协商失败，curl 错误码为 35，网页内容尚未开始正常下载。',
        [('在浏览器打开本条结果中的网址，查看是否也提示「无法建立安全连接」或证书错误。', '浏览器也报错：记录提示原文；浏览器正常：查看故障 App 或代理软件日志中的 TLS 错误。'),
         ('打开 Mac「系统设置 → 通用 → 日期与时间」，核对当前日期、时间和时区。', '时间明显错误时按系统设置纠正，再次检查；时间正确时继续按 TLS 错误文字排查。')], 'TLS'),
    'certificate': ('网站证书校验失败（curl 60）', 'error',
        '工具未能确认网站证书可信。常见原因包括系统时间错误、证书过期、证书链不完整或代理软件替换了证书。',
        [('核对 Mac「系统设置 → 通用 → 日期与时间」，再用浏览器打开本条结果中的网址，阅读证书错误。', '时间错误时纠正后重试；时间正确但仍有证书警告时，保留错误原文，勿跳过警告。'),
         ('使用公司网络或带证书检查的代理时，查看组织提供的证书配置说明。', '按组织确认的正式配置处理；不要为消除报错安装来源不明的证书或关闭证书验证。')], '证书校验'),
    'proxy_handshake': ('代理协议协商失败（curl 97）', 'error',
        '工具已尝试使用代理，但未能完成代理协议协商。常见原因是代理协议、端口或认证要求不匹配。',
        [('打开代理软件，确认它提供的是 HTTP 还是 SOCKS 端口，再核对「检查设置」中的「本机代理地址」。', 'HTTP 端口使用 http://；SOCKS 端口使用 socks5h://。改正后再次检查。')], '代理'),
    'empty': ('服务器关闭了连接，未返回 HTTP 响应（curl 52）', 'error',
        '连接建立后，对方没有发送 HTTP 状态码就结束了连接。网站或代理可能拒绝了这类请求。',
        [('在浏览器打开同一网址，再到代理软件日志中查找该域名的连接关闭记录。', '浏览器正常：工具请求可能受到单独限制；浏览器也失败：保留连接关闭的错误文字，检查网站或代理设置。')], '连接关闭'),
    'receive': ('接收服务器数据失败（curl 56）', 'error',
        'curl 在读取数据时遇到连接错误，本次没有取得 HTTP 状态码。',
        [('点「再次检查」，并在故障 App 重做原操作，观察是否仍在同一步中断。', '只有一个网站持续失败：查看该网站或它的代理规则；多个网站同时失败：查看当前网络连接和代理软件是否断开。')], '连接中断'),
    'body_error': ('已连接到网站，但下载网页内容时出错', 'warn',
        '工具已取得 HTTP 状态码，后续数据传输发生错误。本条结果中的 curl 错误码可用于进一步搜索。',
        [('在浏览器打开同一网址，然后点「再次检查」比较结果。', '浏览器也中途失败：查看代理日志或网站错误；浏览器正常：回到故障 App 重做原操作，记录实际报错。')], '连接中断'),
    'body_unknown': ('记录缺少网页下载是否完成的结果', 'unknown',
        '这条记录有 HTTP 状态码，但没有保存 curl 的结束状态，无法判断内容是否下载完整。',
        [('点「再次检查」，生成一条新记录。', '新记录会保存 HTTP 状态码和 curl 结束状态，显示下载完成、超时或其他具体错误。')], '检查范围'),
    'limit_unknown': ('下载量达到工具上限，记录缺少 HTTP 状态码', 'unknown',
        'curl 错误码 63 表示触及下载量限制，但这条记录没有 HTTP 状态码。需要重新检查以补全结果。',
        [('在浏览器打开同一网址，并点「再次检查」。', '浏览器正常时继续验证原操作；新的检查记录用于确认是否再次触及下载量限制。')], '检查范围'),
    'unknown': ('检查未能完成，需查看运行错误', 'unknown',
        '工具没有取得可用的 HTTP 状态码或明确的 curl 错误结果。可能是命令无法运行，或命令被超时停止。',
        [('点「再次检查」；若结果不变，打开侧栏「原始信息」，找到对应网址的命令和错误。', '提示命令不存在或权限不足时，先处理该运行错误；有 curl 错误码时，复制搜索词查找该错误的含义。')], '未取得'),
}

SEARCH_LABELS = {
    'body_timeout': 'HTTP 页面下载超时', 'size_limit': 'curl max-filesize 文件大小限制',
    'redirect': 'HTTP redirect 重定向', '401': 'HTTP 401 Unauthorized 身份认证',
    '403': 'HTTP 403 Forbidden 访问被拒绝', '407': 'HTTP 407 Proxy Authentication Required 代理认证',
    '429': 'HTTP 429 Too Many Requests 限流', 'server': 'HTTP 5xx server error 服务器错误',
    'http_error': 'HTTP 状态码', 'dns': 'DNS 域名解析失败', 'proxy_dns': 'DNS proxy 代理主机解析失败',
    'tcp': 'TCP connection failed 连接失败', 'timeout': 'curl timeout 请求超时',
    'tls': 'TLS SSL handshake 握手失败', 'certificate': 'TLS certificate 证书校验失败',
    'proxy_handshake': 'SOCKS HTTP proxy handshake 代理协议协商', 'empty': 'curl empty reply from server',
    'receive': 'curl receive failure 接收失败', 'body_error': 'curl transfer error 数据传输错误',
    'body_unknown': 'curl exit code HTTP 下载完成状态', 'limit_unknown': 'curl max-filesize 文件大小限制',
    'unknown': 'curl error 网络检查命令错误', 'path_difference': 'macOS App HTTP SOCKS 代理设置',
    'app_check': 'macOS 网页正常 App 网络连接失败', 'no_results': 'macOS curl 网络检查',
}


def _search_terms(category, members, evidence):
    terms = [SEARCH_LABELS[category]]
    for probe in members:
        http, code = probe.get('http_code'), _code(probe, evidence)
        if http:
            terms.append(f'HTTP {http}')
        if code not in (None, 0):
            terms.append(f'curl {code}')
        terms.append(_host(probe))
    return ' '.join(dict.fromkeys(terms))


def _observed(probe, evidence):
    method = ('本机代理 · ' + {'system': '取自系统设置', 'manual': '手动填写'}.get(probe.get('proxy_source'), '指定地址')) if probe.get('route') == 'explicit_proxy' else '未额外指定代理'
    http, code = probe.get('http_code'), _code(probe, evidence)
    result = f'HTTP {http}' if http else '没有取得 HTTP 状态码'
    result += f'；curl 错误码 {code}' if code not in (None, 0) else '；curl 正常结束' if code == 0 else '；缺少 curl 结束状态'
    return f'{_host(probe)}（{method}）：{result}'


def tested_proxy_address(probe, fallback):
    """Recover the explicit endpoint recorded by different collector versions."""
    if probe.get('proxy_address'):
        return probe['proxy_address']
    label = probe.get('label')
    match = re.fullmatch(r'(?:指定本机代理 |通过本机代理（(?:手动填写|系统设置)）)(\S+)', label) if isinstance(label, str) else None
    return match[1] if match else fallback


def trusted_system_probe(sample, probe):
    """Only a tested endpoint matching this URL's configured proxy represents the system path."""
    if probe.get('route') != 'explicit_proxy' or probe.get('proxy_differs_from_system') is True:
        return False
    if 'system_proxy_for_target' in probe:
        return probe['system_proxy_for_target'] is True
    # Older recordings may contain the address in the label or the proxy_test fact.
    from .collector import parse_proxy, system_proxy_for_target, validate_proxy
    fp = sample.get('fingerprint')
    fields = fp.get('系统代理') if isinstance(fp, dict) else None
    config = next((e for e in sample.get('evidence') or [] if e.get('id') == 'proxy'), None)
    if config is not None and config.get('status') != 'ok':
        return False
    raw = config.get('output') if config else None
    if isinstance(raw, str) and raw.strip() and (raw.lstrip().startswith('<dictionary> {')
            or not isinstance(fields, dict) or not fields or isinstance(fields.get('ExceptionsList'), str)):
        # 旧记录可能把某个接口专用的代理项平铺到了全局指纹中。
        fields = parse_proxy(raw)
    expected = system_proxy_for_target(fields, probe.get('target', ''))
    if not expected:
        return False
    fact_address = next((f.get('value') for f in sample.get('facts') or [] if f.get('id') == 'proxy_test'), '')
    address = tested_proxy_address(probe, fact_address)
    try:
        return validate_proxy(address) == expected
    except ValueError:
        return False


def annotate_system_paths(sample):
    """无损补齐已复制的样本，保证旧记录在呈现、脱敏后仍按同一条路径判断。"""
    for probe in sample.get('probes') or []:
        if probe.get('route') == 'explicit_proxy':
            probe['system_proxy_for_target'] = trusted_system_probe(sample, probe)
    return sample


def comparison_only(sample, probe):
    """Return whether the no-proxy request is a control for this target in this round."""
    return probe.get('route') == 'no_explicit_proxy' and any(
        p.get('target') == probe.get('target') and trusted_system_probe(sample, p)
        for p in sample.get('probes') or [])


def assess(sample):
    probes = sample.get('probes') or []
    evidence = sample.get('evidence') or []
    facts = {f.get('id'): f for f in sample.get('facts') or []}
    primary = [p for p in probes if not comparison_only(sample, p)]
    system_targets = {p.get('target') for p in primary if trusted_system_probe(sample, p)}
    categories = {}
    for p in primary:
        category = _category(p, _code(p, evidence))
        categories.setdefault(category, []).append(p)
    issues = []
    for category, members in categories.items():
        if category == 'ok':
            continue
        title, level, meaning, steps, query = RECIPES[category]
        observed = '；'.join(dict.fromkeys(_observed(p, evidence) for p in members))
        issues.append(dict(id=category, title=title, level=level, observed=observed, meaning=meaning,
                           steps=[dict(action=a, expected=e) for a, e in steps], help_query=query,
                           targets=list(dict.fromkeys(p.get('target') for p in members if p.get('target'))),
                           search_terms=_search_terms(category, members, evidence)))
    # A comparison is meaningful only for the same target in this sweep.
    pairs = defaultdict(dict)
    for p in probes:
        pairs[p.get('target')][p.get('route')] = p
    needs_proxy = []
    comparisons = []
    for target, paths in pairs.items():
        direct, proxy = paths.get('no_explicit_proxy'), paths.get('explicit_proxy')
        if not direct or not proxy:
            continue
        if target in system_targets:
            if not direct.get('http_code') and _category(proxy, _code(proxy, evidence)) == 'ok':
                needs_proxy.append(target)
        elif bool(direct.get('http_code')) != bool(proxy.get('http_code')):
            comparisons.extend((direct, proxy))
    if comparisons:
        issues.insert(0, dict(id='path_difference', title='同一网址使用代理和未指定代理时，检查结果不同', level='warn',
            observed='；'.join(_observed(p, evidence) for p in comparisons),
            targets=list(dict.fromkeys(p['target'] for p in comparisons)),
            meaning='指定的对照代理与未指定代理的请求结果不同。未指定代理的路径仍可能经过 VPN / TUN。',
            steps=[dict(action='打开故障 App 的网络或代理设置，确认其使用的路径，再到代理软件日志核对同一请求。',
                        expected='将 App 实际使用的路径与本轮对应的网址、代理地址和错误对照。')],
            help_query='代理', search_terms=_search_terms('path_difference', comparisons, evidence)))
    if needs_proxy:
        issues.append(dict(id='app_proxy_hint', title='若 App 仍无法访问，请核对它是否使用系统代理', level='info',
            targets=needs_proxy, observed='、'.join(_host(pairs[t]['explicit_proxy']) for t in needs_proxy)
            + ' 经系统代理下载完成，未指定代理时未取得 HTTP 响应。',
            meaning='对于依赖代理的网站，这种路径差异可以预期。未指定代理的对照仍可能经过 VPN / TUN。',
            steps=[dict(action='若原来的操作仍失败，查看该 App 的代理设置，选择“使用系统代理”后重试。',
                        expected='App 能完成原操作时，无需调整网络设置。')],
            help_query='代理', search_terms='macOS App 使用系统代理'))
    if not issues and probes:
        issues.append(dict(id='app_check', title='连接检查通过，请验证原来失败的操作', level='ok',
            observed='所选网址已完成本次连接检查和内容下载，具体 HTTP 状态码见网址结果。',
            meaning='本轮已检查这些网址的连接和内容下载。登录、聊天、上传和视频通话需要在实际 App 中操作验证。',
            steps=[dict(action='回到出问题的 App，重做刚才失败的操作一次。', expected='操作恢复：可以结束检查；仍然失败：记下 App 的错误文字，查看其网络或代理设置。'),
                   dict(action='如果 App 只是偶尔卡住，打开侧栏「持续观察」开始记录，在故障和恢复时填写现象。', expected='查看这些时间点附近是否有网站检查失败，或网络、代理、DNS 设置变化。')],
            help_query='App', targets=list(dict.fromkeys(p.get('target') for p in probes if p.get('target'))), search_terms=_search_terms('app_check', probes, evidence)))
    if not probes:
        issues.append(dict(id='no_results', title='先开始一次网络检查', level='unknown', observed='这段记录没有网站检查结果。',
            meaning='开始检查后，工具会读取本机配置并访问所选网址。',
            steps=[dict(action='打开「当前检查」，点击「开始检查」。', expected='完成后查看每个网址的 HTTP 状态码、下载结果和操作建议。')],
            help_query='检查范围', targets=[], search_terms=_search_terms('no_results', [], evidence)))
        title, level, explanation, next_action = '还没有检查结果', 'unknown', '请开始一次检查，读取本机配置并测试所选网址。', 'recheck'
    else:
        answered = sum(bool(p.get('http_code')) for p in primary)
        if answered == 0:
            known_error = any(RECIPES[c][1] == 'error' for c in categories) or any(p.get('status') == 'error' for p in primary)
            level = 'error' if known_error else 'unknown'
        elif answered < len(primary):
            level = 'warn'
        elif set(categories) == {'407'}:
            level = 'warn'
        elif set(categories) == {'ok'}:
            level = 'ok'
        else:
            level = 'unknown' if set(categories) == {'body_unknown'} else 'warn'
        hosts = {p.get('target'): _host(p) for p in primary}
        all_targets = list(hosts)
        attention = {p.get('target') for c, members in categories.items() if c != 'ok' for p in members}
        passed = [t for t in all_targets if t not in attention]
        if not attention:
            title = f'{len(passed)} 个网址通过连接检查'
        else:
            issue_categories = [category for category in categories if category != 'ok']
            prefix = f'{len(passed)} 个网址通过检查，' if passed else ''
            count = len(attention)
            specific = {
                'body_timeout': f'{count} 个网址下载超时',
                'size_limit': f'{count} 个网址达到下载量上限',
                'redirect': f'{count} 个网址要求跳转',
                'dns': f'{count} 个网址 DNS 解析失败',
                'proxy_dns': '代理地址 DNS 解析失败',
                'tcp': f'{count} 个网址 TCP 连接失败',
                'timeout': f'{count} 个网址请求超时',
                'tls': f'{count} 个网址 TLS 连接失败',
                'certificate': f'{count} 个网址证书校验失败',
                '401': f'{count} 个网址返回 HTTP 401',
                '403': f'{count} 个网址返回 HTTP 403',
                '407': '代理服务器要求登录（HTTP 407）',
                '429': f'{count} 个网址返回 HTTP 429',
                'server': f'{count} 个网址返回 HTTP 5xx',
                'http_error': f'{count} 个网址返回 HTTP 错误',
            }
            title = prefix + (specific.get(issue_categories[0], f'{count} 个网址未完成检查') if len(issue_categories) == 1 else f'{count} 个网址需要查看')
        if system_targets and system_targets == set(all_targets):
            title = '经系统代理：' + title
        parts = []
        if passed:
            parts.append('通过连接检查：' + '、'.join(hosts[t] for t in passed) + '。')
        if attention:
            parts.append('需要查看：' + '、'.join(hosts[t] for t in all_targets if t in attention) + '。按各项错误说明逐项处理。')
        if system_targets:
            parts.append('已确认系统代理的网址按该代理路径判断，未指定代理的结果保留作对照。')
        if needs_proxy:
            parts.append(f'{len(needs_proxy)} 个网址本轮仅经系统代理取得响应。')
        parts.append('本次没有测试 App 登录、聊天、上传和视频通话。')
        explanation = ''.join(parts)
        next_action = 'observe' if level == 'ok' else 'help' if '429' in categories else 'recheck'
    required = {'proxy', 'interfaces', 'route4', 'dns'}
    local_known = required.issubset({e.get('id') for e in evidence}) and all(e.get('status') == 'ok' for e in evidence if e.get('id') in required)
    if not local_known:
        explanation += ' 部分本机配置读取失败或没有记录，请在侧栏「原始信息」查看具体命令。'
    explicit = [p for p in probes if p.get('route') == 'explicit_proxy']
    proxy_status = 'info' if not explicit else 'ok' if all(_category(p, _code(p, evidence)) == 'ok' for p in explicit) else 'warn' if any(p.get('http_code') for p in explicit) else 'error'
    dns_items = [f for key, f in facts.items() if str(key).startswith('dns_lookup_')]
    checks = [
        dict(id='local', label='本机网络设置', status='ok' if local_known else 'unknown', detail='读取网络接口、路由、系统代理和 VPN 设置，确认电脑当前使用的网络配置。'),
        dict(id='dns', label='域名解析（DNS）', status='ok' if dns_items and all(f.get('level') == 'ok' for f in dns_items) else 'unknown', detail='通过 macOS 查询所选域名对应的 IP 地址，结果可能来自本机缓存。App 或代理也可能使用自己的 DNS。'),
        dict(id='web', label='网址连接与内容下载', status=level, detail=f'执行 {len(probes)} 次网址请求，记录 HTTP 状态码、下载耗时和 curl 错误码。未测试 App 登录、聊天和上传。'),
        dict(id='proxy', label='本机代理连接检查', status=proxy_status, detail='额外通过指定的本机代理访问同一组网址，可与未指定代理的检查比较。' if explicit else '未设置可用的本机代理地址，本轮没有执行代理连接对照。'),
    ]
    for check in checks:
        check['status_text'] = {'ok': '已完成', 'warn': '需查看', 'error': '失败', 'unknown': '未取得完整结果', 'info': '未设置，已跳过'}[check['status']]
    return dict(snapshot_note="这是单次快照，无法判断偶发问题；如果故障时有时无，请使用持续观察。",
                title=title, level=level, explanation=explanation, next_action=next_action, scope=SCOPE, issues=issues, checks=checks)


def _readable_value(value):
    if value is None:
        return '未记录'
    if isinstance(value, str):
        if value.startswith('status:'):
            state = value.split(':', 1)[1].strip()
            return {'active': '接口已启用（active）', 'inactive': '接口未启用（inactive）'}.get(state, '接口状态 ' + state)
        if value.startswith('inet '): return 'IPv4 地址 ' + value[5:]
        if value.startswith('inet6 '): return 'IPv6 地址 ' + value[6:]
        return value
    if isinstance(value, list): return '、'.join(_readable_value(v) for v in value) or '无'
    return str(value)


def _probe_change_value(value):
    if value is None: return '未检查'
    pieces = str(value).split(':', 2)
    code, status = pieces[0], pieces[1] if len(pieces) > 1 else ''
    curl_code = pieces[2] if len(pieces) > 2 else ''
    failures = {'5': '代理地址解析失败', '6': 'DNS 解析失败', '7': 'TCP 连接失败', '28': '请求超时', '35': 'TLS 握手失败', '60': '证书校验失败', '52': '连接被关闭', '56': '接收数据失败', '97': '代理协议协商失败'}
    if code == '0':
        reason = failures.get(curl_code, '检查失败' if status == 'error' else '检查未完成')
        return '未收到 HTTP 响应（' + reason + '）'
    suffix = '网页下载超时' if curl_code == '28' else '达到工具下载量上限' if curl_code == '63' else {'ok': '下载完成', 'warn': '需查看下载结果或状态码', 'error': '检查失败', 'unknown': '结果未完整取得'}.get(status, status)
    return 'HTTP ' + code + ('，' + suffix if suffix else '')


def describe_change(key, before, after):
    if key == '探测状态' and isinstance(before, dict) and isinstance(after, dict):
        lines = []
        for target in sorted(before.keys() | after.keys()):
            if before.get(target) == after.get(target): continue
            url, _, route = target.partition('|')
            host = urlsplit(url).hostname or url
            method = '通过本机代理' if route == 'explicit_proxy' else '未额外指定代理'
            lines.append(f'{host}（{method}）：{_probe_change_value(before.get(target))} → {_probe_change_value(after.get(target))}')
        return '；'.join(lines)
    if isinstance(before, list) and isinstance(after, list) and all(isinstance(x, str) for x in before + after):
        added = [x for x in after if x not in before]
        removed = [x for x in before if x not in after]
        parts = []
        if added: parts.append('新增 ' + '、'.join(_readable_value(x) for x in added[:8]) + (' 等' if len(added) > 8 else ''))
        if removed: parts.append('移除 ' + '、'.join(_readable_value(x) for x in removed[:8]) + (' 等' if len(removed) > 8 else ''))
        return key + '：' + ('，'.join(parts) or '顺序发生变化')
    if isinstance(before, dict) and isinstance(after, dict):
        changed = [k for k in sorted(before.keys() | after.keys()) if before.get(k) != after.get(k)]
        return key + '：' + '，'.join(describe_change(k, before.get(k), after.get(k)) for k in changed)
    return f'{key}：{_readable_value(before)} → {_readable_value(after)}'


def probe_outcome(probe, evidence):
    category = _category(probe, _code(probe, evidence))
    # 收到 HTTP 状态码且正常、跳转、认证/限流或触及下载上限，均计为网络可达。
    # 收到响应后下载超时等情况仍计为失败，与单轮的 HTTP 响应数分开统计。
    return category, bool(probe.get('http_code')) and category in {
        'ok', 'redirect', '401', '403', '407', '429', 'size_limit'}


def _session_pattern(states):
    if len(states) < 3 or None in states:
        reason = '样本不足，至少观察 3 轮。' if len(states) < 3 else '部分轮次缺少网址检查结果，无法判断完整的变化过程。'
        return 'insufficient', '观察资料不足', 'unknown', reason
    transitions = sum(a != b for a, b in zip(states, states[1:]))
    if transitions == 0:
        if states[0]:
            return 'stable_ok', '观察期间持续可达', 'ok', '每轮各网址用于判断的路径均达到网络可达标准。'
        return 'persistent_fail', '每轮均有连接失败', 'error', '每轮至少一个网址在用于判断的路径上未达到网络可达标准。'
    if transitions > 1:
        return 'intermittent', '连接时好时坏', 'warn', '观察期间多次在全部可达与出现失败之间切换。'
    if states[-1]:
        return 'recovered', '连接已恢复', 'ok', '前段观察出现失败，随后各轮均可达。'
    return 'degrading', '连接由可达转为失败', 'error', '前段观察全部可达，随后各轮出现失败。'


def _session_scope(failed_targets, compared_routes, failed_rounds, all_failed_rounds):
    if not failed_rounds:
        return 'none', '没有观察到失败。'
    if all_failed_rounds * 2 > failed_rounds:
        return 'all_targets', '多数失败轮次中，多个网址在所有受测路径上均未通过。请结合 HTTP 和 curl 结果区分网站响应问题与本机连接问题。'
    if compared_routes == {'explicit_proxy'}:
        return 'proxy_path_only', '失败仅出现在指定代理的路径，同轮同一网址的另一条路径可达。'
    if compared_routes == {'no_explicit_proxy'}:
        return 'direct_path_only', '失败仅出现在未单独指定代理的路径，同轮同一网址通过指定代理可达。'
    if len(failed_targets) == 1:
        return 'single_target', '观察到的失败集中在一个网址。'
    return 'none', '失败分散在不同网址或路径，现有结果无法归入单一范围。'


def _onset_changes(previous, current):
    if not isinstance(previous, dict) or not isinstance(current, dict):
        return []
    changes = []
    # 只比较两轮均有记录的配置；探测状态是故障现象，不作为配置变化。
    for key in sorted(previous.keys() & current.keys()):
        old, new = previous[key], current[key]
        if old == new or key in {'探测状态', '目标系统解析'}:
            continue
        if key == '代理软件模式与策略组' and isinstance(old, list) and isinstance(new, list):
            def clients(items):
                return {c['app']: c for c in items if isinstance(c, dict) and c.get('app')}
            before, after = clients(old), clients(new)
            for app in sorted(before.keys() & after.keys()):
                a, b = before[app], after[app]
                if a.get('mode') and b.get('mode') and a['mode'] != b['mode']:
                    changes.append(describe_change('代理软件模式', a['mode'], b['mode']))
                # 接口读取失败也会留下空组列表，不能据此判为节点切换。
                groups_known = all(isinstance(c.get('groups'), list) and
                                   (c['groups'] or c.get('status') == 'ok') for c in (a, b))
                if groups_known and a['groups'] != b['groups']:
                    changes.append('策略组配置或所选节点发生变化。')
            if before.keys() != after.keys() or any(before[k].get('status') != after[k].get('status')
                                                   for k in before.keys() & after.keys()):
                changes.append('可读取的代理软件或其读取状态发生变化。')
        else:
            changes.append(describe_change(key, old, new))
    return changes


def _target_stats(observations):
    failures = Counter()
    streak = longest = 0
    times = []
    previous = -2
    for index, reachable, category, latency in observations:
        if not reachable:
            failures[category] += 1
        streak = 0 if reachable else (streak + 1 if index == previous + 1 else 1)
        longest = max(longest, streak)
        previous = index
        if isinstance(latency, (float, int)):
            times.append(latency)
    times.sort()

    def percentile(fraction):
        if not times:
            return None
        pos = (len(times) - 1) * fraction
        lo = int(pos)
        return round(times[lo] + (times[min(lo + 1, len(times) - 1)] - times[lo]) * (pos - lo), 2)

    fail_count = sum(failures.values())
    return dict(success_rate=(len(observations) - fail_count) / len(observations),
                fail_count=fail_count, longest_fail_streak=longest,
                first_state='ok' if observations[0][1] else 'fail',
                last_state='ok' if observations[-1][1] else 'fail',
                main_error=failures.most_common(1)[0][0] if failures else None,
                latency=dict(p50=percentile(.5), p95=percentile(.95), max=times[-1] if times else None))


def _session_notes(samples, events):
    def instant(value):
        try:
            return datetime.fromisoformat(value).timestamp()
        except (TypeError, ValueError, OverflowError):
            return None

    dated = [(time, sample) for sample in samples if (time := instant(sample.get('timestamp'))) is not None]
    times = [time for time, _ in dated]
    def title(i):
        if 0 <= i < len(dated):
            sample = dated[i][1]
            # 旧快照的标题可能把已验证系统代理的网址按无代理路径判错。
            if any(trusted_system_probe(sample, p) for p in sample.get('probes') or []):
                return assess(sample)['title']
            return (sample.get('summary') or {}).get('title') or assess(sample)['title']
        return None

    notes = []
    for event in events:
        if event.get('title') == '人工标记':
            stamp = event.get('timestamp')
            t = instant(stamp)
            # 同一秒记录的采样归入标记之前；按真实时间比较，支持时区变化。
            i = bisect_right(times, t) if t is not None else None
            notes.append(dict(timestamp=stamp, before=title(i - 1) if i is not None else None,
                              after=title(i) if i is not None else None))
    return notes


def _path_key(sample, probe):
    target, route = probe.get('target'), probe.get('route')
    if route != 'explicit_proxy':
        return target, route
    fallback = next((f.get('value') for f in sample.get('facts') or [] if f.get('id') == 'proxy_test'), '')
    return (target, route, probe.get('proxy_source'), trusted_system_probe(sample, probe),
            tested_proxy_address(probe, fallback))


def _rechecked(failed, passed):
    # A legacy explicit probe without a recorded endpoint cannot prove a match.
    return bool(failed and failed <= passed and all(key[1] != 'explicit_proxy' or key[-1] for key in failed))


def _success(probe, category):
    return category == 'ok' and 200 <= int(probe.get('http_code') or 0) < 300


def assess_session(samples, events):
    observations = defaultdict(list)
    states, triggers = [], []
    failed_targets, compared_routes = set(), set()
    failed_rounds = all_failed_rounds = comparison_failures = 0
    system_observed = False
    qualified_responses = set()
    failed_paths = set()
    for index, sample in enumerate(samples):
        results, judged, successful = {}, {}, set()
        for probe in sample.get('probes') or []:
            target, route = probe.get('target'), probe.get('route')
            if not target or not route:
                continue
            category, reachable = probe_outcome(probe, sample.get('evidence') or [])
            results[target, route] = reachable
            if comparison_only(sample, probe):
                comparison_failures += not reachable
            else:
                judged[target, route] = reachable
                if not reachable:
                    failed_paths.add(_path_key(sample, probe))
                elif _success(probe, category):
                    successful.add(_path_key(sample, probe))
                system_observed = system_observed or trusted_system_probe(sample, probe)
                if reachable and category != 'ok':
                    qualified_responses.add(category)
            observations[f'{target}|{route}'].append((index, reachable, category, probe.get('latency_ms')))
        state = all(judged.values()) if judged else None
        if state is False:
            failed_rounds += 1
            all_failed_rounds += len({t for t, _ in results}) > 1 and not any(results.values())
            for (target, route), reachable in judged.items():
                if not reachable:
                    failed_targets.add(target)
                    other = 'no_explicit_proxy' if route == 'explicit_proxy' else 'explicit_proxy'
                    compared_routes.add(route if results.get((target, other)) else None)
            if not states or states[-1] is not False:
                previous = (samples[index - 1].get('fingerprint') or {}) if index else {}
                changes = _onset_changes(previous, sample.get('fingerprint') or {})
                triggers.append(dict(timestamp=sample.get('timestamp'), changes=changes))
        states.append(state)
    pattern, title, level, explanation = _session_pattern(states)
    if pattern == 'recovered' and not _rechecked(failed_paths, successful):
        pattern, title, level = 'insufficient', '原失败路径尚未全部验证', 'warn'
        explanation = '最近一轮未在所有原失败网址和相同路径上完成 HTTP 2xx 请求，无法确认恢复。'
    scope, scope_explanation = _session_scope(failed_targets, compared_routes, failed_rounds, all_failed_rounds)
    if system_observed:
        explanation += '已确认系统代理的网址按系统代理路径判断。'
        if comparison_failures:
            explanation += '未指定代理的对照出现过失败，逐路径统计保留了这些结果。'
        if not failed_rounds:
            scope_explanation = '用于判断的路径均可达。'
    if qualified_responses:
        caveats = {'407': '代理要求认证（HTTP 407），目标网站访问尚未验证',
                   '401': 'HTTP 401 需登录', '403': 'HTTP 403 拒绝访问', '429': 'HTTP 429 限流',
                   'redirect': '重定向后的页面未检查', 'size_limit': '触及下载上限'}
        explanation += '可达统计中包含' + '、'.join(caveats[c] for c in sorted(qualified_responses)) + '。'
        if pattern == 'stable_ok':
            title, level = '持续收到响应，部分访问结果需核对', 'warn'
    if pattern == 'insufficient':
        scope, scope_explanation = 'none', '缺少完整观察结果，暂不判断故障范围。'
    return dict(sample_count=len(samples), started=samples[0].get('timestamp') if samples else None,
                ended=samples[-1].get('timestamp') if samples else None, enough=len(samples) >= 3,
                pattern=pattern, title=title, level=level, explanation=explanation,
                scope=scope, scope_explanation=scope_explanation,
                targets={key: _target_stats(rows) for key, rows in observations.items()},
                triggers=triggers, notes=_session_notes(samples, events))


def _error_kind(error):
    for kind, pattern in [('429', r'(?<!\d)429(?!\d)|限流|too many requests'),
                          ('407', r'(?<!\d)407(?!\d)|代理认证'),
                          ('402', r'(?<!\d)402(?!\d)'),
                          ('403', r'(?<!\d)403(?!\d)|forbidden|拒绝访问'),
                          ('401', r'(?<!\d)401(?!\d)|unauthorized|登录过期|认证失败'),
                          ('timeout', r'timed?\s*out|超时')]:
        if re.search(pattern, str(error), re.I):
            return kind
    return ''


def reproduction_rows(attempt, target):
    """Keep comparison probes separate from evidence for the original request."""
    for sample in attempt.get('samples') or []:
        for p in sample.get('probes') or []:
            if not p.get('target') or not p.get('route'):
                continue
            category, reachable = probe_outcome(p, sample.get('evidence') or [])
            role = '服务' if p['target'] == target else '参照'
            if comparison_only(sample, p):
                role += '对照'
            yield (sample, p, role, category, reachable)


def assess_reproduction(reproduction):
    attempts = reproduction.get('attempts') or []
    latest = attempts[-1] if attempts else {}
    outcome = latest.get('outcome')
    target = latest.get('target', reproduction.get('target'))
    identity = ('app', 'operation', 'target')
    comparable = [a for a in attempts if all(a.get(k, reproduction.get(k)) ==
                   latest.get(k, reproduction.get(k)) for k in identity)]
    failed, passed = set(), set()
    for attempt in comparable:
        if attempt.get('outcome') in ('cancelled', 'timeout'):
            continue
        for sample, p, role, category, reachable in reproduction_rows(attempt, target):
            if role != '服务':
                continue
            if not reachable:
                failed.add(_path_key(sample, p))
            if attempt is latest and sample is attempt['samples'][-1] and _success(p, category):
                passed.add(_path_key(sample, p))
    recovered = _rechecked(failed, passed)
    rows = list(reproduction_rows(latest, target))
    service = [r for r in rows if r[2] == '服务']
    focus = [r for r in service if r[0].get('phase') == 'during'] or service
    categories = {r[3] for r in focus}
    error = _error_kind(latest.get('error'))
    codes = {str(r[1].get('http_code')) for r in focus}
    codes.update(str(r[1].get('http_code')) for r in service if r[0] is latest['samples'][-1])
    auth = next((kind for kind in ('407', '429', '401', '403', '402') if kind in codes), '')
    kind = auth if error == 'timeout' and auth else error or auth
    details = []
    if outcome == 'timeout':
        details.append('复现已超时，未收到操作结果。')
    elif outcome == 'cancelled':
        details.append('本次复现已取消。')
    samples = latest.get('samples') or []
    if reproduction.get('status') in ('completed', 'timeout', 'cancelled') and latest.get('app'):
        phases = {s.get('phase') for s in samples}
        missing = [label for phase, label in [('before', '操作前'), ('during', '操作中'), ('after', '操作后')]
                   if phase not in phases]
        if missing:
            details.append('未采到' + '、'.join(missing) + '的数据。')
    unavailable = [label for key, label in [('proxy', '系统代理'), ('dns', 'DNS 解析器'),
                   ('route4', 'IPv4 默认路由'), ('route6', 'IPv6 默认路由')]
                   if any(key in s.get('unavailable', []) for s in samples)]
    if unavailable:
        details.append('复现期间未能完整读取' + '、'.join(unavailable) + '。')
    if reproduction.get('references') == []:
        details.append('本轮检查没有其他站点可作参照。')
    if len(comparable) > 1:
        details.append(f'同一操作和目标共尝试 {len(comparable)} 次，其中 {sum(a.get("outcome") == "failure" for a in comparable)} 次反馈失败。')
    snapshots = [s.get('fingerprint') or {} for s in latest.get('samples') or []]
    changes = [key for key in ('系统代理', 'DNS 解析器', 'IPv4 默认路由', 'IPv6 默认路由')
               if any(key in a and key in b and a[key] != b[key] for a, b in zip(snapshots, snapshots[1:]))]
    if changes:
        details.append('复现期间' + '、'.join(changes) + '发生变化，尚无法确认影响。')
    if latest.get('change'):
        details.append('已记录用户调整，无法据此确认因果。')
    if service:
        for phase, label in [('before', '操作前'), ('during', '操作中'), ('after', '操作后')]:
            readings = [r for r in service if r[0].get('phase') == phase]
            if readings:
                count = sum(_success(r[1], r[3]) for r in readings)
                details.append(f'{label}服务请求成功 {count}/{len(readings)}。')
    if recovered:
        details.append('原失败网址在相同路径上已完成 HTTP 2xx 请求。')
    elif not service:
        details.append('没有对应服务网址的探测结果。')
    elif auth:
        details.append(f'服务探测收到 HTTP {auth}，未验证实际访问权限。')
    elif all(_success(r[1], r[3]) for r in service):
        details.append('服务网址探测成功，无法据此判断 App 内的操作。')
    elif any(not r[4] for r in service):
        details.append('服务网址探测出现失败。')
    else:
        details.append('服务网址有响应，尚未验证完整访问。')
    if outcome == 'success':
        status, title = 'confirmed_recovered', '用户确认原操作已成功'
        step = '保留当前设置，若再次失败请记录当时的操作和时间。'
    else:
        if outcome == 'failure':
            status, title = 'failed', '用户反馈原操作仍失败'
        elif outcome == 'occasional':
            status, title = 'occasional', '用户反馈问题偶发'
        elif recovered and outcome not in ('timeout', 'cancelled'):
            status, title = 'probe_recovered', '仅网址探测恢复，原操作尚未确认'
        else:
            status, title = 'unverified', '原操作尚未验证'
        steps = {
            '401': '在原 App 核对当前账号的登录状态。',
            '402': '在原 App 核对服务提示和账号可用额度。',
            '403': '核对当前账号是否有权执行该操作。',
            '407': '在代理客户端核对代理认证状态。',
            '429': '按服务提示的等待时间暂停重试，之后只复试一次。',
        }
        proxy_split = any(trusted_system_probe(s, p) and not reachable and any(
            other is s and role == '服务对照' and _success(q, category)
            for other, q, role, category, _ in rows) for s, p, _, _, reachable in focus)
        if kind in steps:
            if error == kind:
                details.append('用户报错包含认证、访问限制或限流线索。')
            step = steps[kind]
        elif proxy_split:
            details.append('同轮系统代理路径失败，未指定代理的对照成功。')
            step = '核对系统代理端口是否与本机代理客户端的监听端口一致。'
        elif recovered:
            step = '保持当前设置，在原 App 复试同一操作并记录结果。'
        elif any(not r[4] for r in focus) and any(
                ref is s and role == '参照' and _success(q, cat) and _path_key(ref, q)[1:] == _path_key(s, p)[1:]
                for s, p, _, _, ok in focus if not ok for ref, q, role, cat, _ in rows):
            details.append('同轮相同路径有参照网站成功。')
            step = '在同一网络用浏览器打开该服务网址，对比 App 的结果。'
        elif any(not r[4] and trusted_system_probe(r[0], r[1]) for r in focus):
            step = '核对系统代理地址和端口与代理客户端的实际设置是否一致。'
        elif error == 'timeout' or categories & {'timeout', 'body_timeout'}:
            step = '记录原操作等待多久后超时，与网址探测的 6 秒时限对照。'
        elif not target:
            step = '补充出问题的服务网址后复试，参照网站无法代替该服务。'
        elif outcome == 'failure' and service and all(_success(r[1], r[3]) for r in service):
            step = '在原 App 查看这次失败的具体错误码。'
        else:
            step = '保持当前设置，在原 App 复试同一操作并记录结果。'
    return dict(status=status, title=title, explanation=''.join(details), next_step=step)
