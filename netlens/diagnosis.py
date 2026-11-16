"""Evidence-based explanations and reversible next steps; no network mutations."""
from urllib.parse import urlsplit

SCOPE = ('读取这台 Mac 的 Wi‑Fi/有线接口、路由、DNS、系统代理和 VPN 设置，再用 curl 向所选网址发送一次不带账号信息的 GET 请求。'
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


def assess(sample):
    probes = sample.get('probes') or []
    evidence = sample.get('evidence') or []
    facts = {f.get('id'): f for f in sample.get('facts') or []}
    categories = {}
    for p in probes:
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
    for target in dict.fromkeys(p.get('target') for p in probes):
        pair = [p for p in probes if p.get('target') == target]
        if len(pair) > 1 and any(p.get('http_code') for p in pair) and any(not p.get('http_code') for p in pair):
            issues.insert(0, dict(id='path_difference', title='同一网址使用代理和未指定代理时，检查结果不同', level='warn',
                observed='；'.join(_observed(p, evidence) for p in pair), targets=[target],
                meaning='一组检查单独使用了本机代理，另一组按系统路由发送请求。后者仍可能经过 VPN / TUN。先核对故障 App 使用哪种代理设置。',
                steps=[dict(action='打开故障 App 的网络或代理设置，查看它选择了「系统代理」、自定义代理还是不使用代理；同时在代理软件日志中查找该 App 的请求。',
                            expected='确认 App 的代理地址和端口与代理软件一致；日志没有该 App 请求时，继续检查 App 自己的代理支持或配置。')],
                help_query='代理', search_terms=_search_terms('path_difference', pair, evidence)))
            break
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
        answered = sum(bool(p.get('http_code')) for p in probes)
        if answered == 0:
            level = 'error' if any(p.get('status') == 'error' for p in probes) else 'unknown'
        elif answered < len(probes):
            level = 'warn'
        elif set(categories) == {'407'}:
            level = 'warn'
        elif set(categories) == {'ok'}:
            level = 'ok'
        else:
            level = 'unknown' if set(categories) == {'body_unknown'} else 'warn'
        all_hosts = list(dict.fromkeys(_host(p) for p in probes))
        attention_hosts = list(dict.fromkeys(_host(p) for category, members in categories.items() if category != 'ok' for p in members))
        passed_hosts = [host for host in all_hosts if host not in attention_hosts]
        if not attention_hosts:
            title = f'{len(passed_hosts)} 个网址通过连接检查'
        else:
            issue_categories = [category for category in categories if category != 'ok']
            prefix = f'{len(passed_hosts)} 个网址通过检查，' if passed_hosts else ''
            count = len(attention_hosts)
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
        parts = []
        if passed_hosts:
            parts.append('通过连接检查：' + '、'.join(passed_hosts) + '。')
        if attention_hosts:
            parts.append('需要查看：' + '、'.join(attention_hosts) + '。按各项错误说明逐项处理。')
        parts.append('本次没有测试 App 登录、聊天、上传和视频通话。')
        explanation = ''.join(parts)
        next_action = 'observe' if level == 'ok' else 'help' if '429' in categories else 'recheck'
    required = {'proxy', 'interfaces', 'route4', 'dns'}
    local_known = required.issubset({e.get('id') for e in evidence}) and all(e.get('status') == 'ok' for e in evidence if e.get('id') in required)
    if not local_known:
        explanation += ' 部分本机配置读取失败或没有记录，请在侧栏「原始信息」查看具体命令。'
    explicit = [p for p in probes if p.get('route') == 'explicit_proxy']
    proxy_status = 'info' if not explicit else 'ok' if all(p.get('status') == 'ok' for p in explicit) else 'warn' if any(p.get('http_code') for p in explicit) else 'error'
    dns_items = [f for key, f in facts.items() if str(key).startswith('dns_lookup_')]
    checks = [
        dict(id='local', label='本机网络设置', status='ok' if local_known else 'unknown', detail='读取网络接口、路由、系统代理和 VPN 设置，确认电脑当前使用的网络配置。'),
        dict(id='dns', label='域名解析（DNS）', status='ok' if dns_items and all(f.get('level') == 'ok' for f in dns_items) else 'unknown', detail='通过 macOS 查询所选域名对应的 IP 地址，结果可能来自本机缓存。App 或代理也可能使用自己的 DNS。'),
        dict(id='web', label='网址连接与内容下载', status=level, detail=f'执行 {len(probes)} 次网址请求，记录 HTTP 状态码、下载耗时和 curl 错误码。未测试 App 登录、聊天和上传。'),
        dict(id='proxy', label='本机代理连接检查', status=proxy_status, detail='额外通过指定的本机代理访问同一组网址，可与未指定代理的检查比较。' if explicit else '未设置可用的本机代理地址，本轮没有执行代理连接对照。'),
    ]
    for check in checks:
        check['status_text'] = {'ok': '已完成', 'warn': '需查看', 'error': '失败', 'unknown': '未取得完整结果', 'info': '未设置，已跳过'}[check['status']]
    return dict(title=title, level=level, explanation=explanation, next_action=next_action, scope=SCOPE, issues=issues, checks=checks)
