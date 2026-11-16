"""Read-only local proxy controller snapshots. Credentials never enter result objects."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import ipaddress
import json
from pathlib import Path
import plistlib
import re
import subprocess
import urllib.error
import urllib.request
from urllib.parse import urlsplit

LIMIT = 2 * 1024 * 1024
MANUAL = {
 'Stash': ['打开 Stash，查看首页的规则／全局／直连模式。', '在策略组页面记录相关组当前选择；在「连接」中找到故障网址，查看命中规则和代理链。', '如果希望自动读取，在 Stash 设置中核对本机控制端口及外部访问状态；不要公开 API 密钥或开启不需要的局域网访问。'],
 'Clash Verge Rev': ['打开 Clash Verge Rev，在首页核对规则／全局／直连模式。', '在「代理」查看相关策略组选择，在「连接」找到故障网址并查看规则与代理链。', '在应用设置中核对外部控制器是否启用及本机地址；不要将密钥填入备注或报告。'],
 'Shadowrocket': ['打开 Shadowrocket 查看全局路由模式。', '查看所选节点，并在连接记录中找到故障网址，记录命中规则。', '此版本尚无经过验证的 Shadowrocket 本机控制接口，请手动补充上述文字；遮住订阅链接、账号与密钥。']}


def scalar(value):
    value = value.strip()
    if value.startswith('"'):
        try: return json.loads(value)
        except ValueError: return ''
    if value.startswith("'") and value.endswith("'"): return value[1:-1].replace("''", "'")
    return value.split(' #', 1)[0].strip()


def loopback_endpoint(value):
    if not isinstance(value, str): raise ValueError('controller')
    parsed = urlsplit(value if '://' in value else 'http://' + value)
    if parsed.scheme != 'http' or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/'):
        raise ValueError('controller')
    if parsed.hostname != 'localhost' and not ipaddress.ip_address(parsed.hostname or '').is_loopback: raise ValueError('controller')
    if not parsed.port: raise ValueError('controller')
    return f'http://{parsed.netloc}'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None


def request(endpoint, secret, path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    headers = {'Authorization': 'Bearer ' + secret} if secret else {}
    req = urllib.request.Request(endpoint + path, headers=headers, method='GET')
    with opener.open(req, timeout=1.5) as response:
        data = response.read(LIMIT + 1)
    if len(data) > LIMIT: raise ValueError('response_too_large')
    result = json.loads(data)
    if not isinstance(result, dict): raise ValueError('response_format')
    return result


def text(value):
    # No arbitrary controller object or exception message is persisted.
    return str(value)[:300] if isinstance(value, (str,int,float)) else ''


def snapshot(app, endpoint, secret, fetch=request):
    out = {'app': app, 'status': 'unknown', 'source': '本机只读控制接口', 'mode': '', 'groups': [], 'connections': [], 'reason': '', 'manual_steps': MANUAL[app], 'errors': []}
    results = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {name: pool.submit(fetch, endpoint, secret, path) for name,path in [('configs','/configs'),('proxies','/proxies'),('connections','/connections')]}
        for name, future in futures.items():
            try: results[name] = future.result()
            except urllib.error.HTTPError as exc:
                out['errors'].append({'part':name,'reason':'控制接口需要有效认证，未读取到可用密钥。' if exc.code in (401,403) else f'控制接口返回 HTTP {exc.code}。'})
            except (OSError, ValueError, urllib.error.URLError):
                out['errors'].append({'part':name,'reason':'本机控制接口未响应、响应超时或格式不受支持；可能未启用或端口已改变。'})
    mode = results.get('configs',{}).get('mode')
    if mode in ('rule','global','direct','script'): out['mode'] = mode
    proxies = results.get('proxies',{}).get('proxies',{})
    if isinstance(proxies,dict):
        for name,p in list(proxies.items())[:512]:
            if isinstance(p,dict) and 'now' in p:
                out['groups'].append({'name':text(name),'type':text(p.get('type')),'selected':text(p.get('now'))})
    connections = results.get('connections',{}).get('connections',[])
    if isinstance(connections,list):
        out['connection_count'] = len(connections)
        out['connections_truncated'] = len(connections)>128
        for conn in connections[:128]:
            if not isinstance(conn,dict): continue
            meta=conn.get('metadata',{})
            if not isinstance(meta,dict): meta={}
            out['connections'].append({'host':text(meta.get('host','')), 'destination_ip':text(meta.get('destinationIP','')), 'destination_port':text(meta.get('destinationPort','')), 'network':text(meta.get('network','')), 'rule':text(conn.get('rule','')), 'rule_payload':text(conn.get('rulePayload','')), 'chains':[text(x) for x in conn.get('chains',[])[:16]] if isinstance(conn.get('chains'),list) else [], 'start':text(conn.get('start',''))})
    for part, valid in [('configs', bool(out['mode'])), ('proxies', isinstance(results.get('proxies', {}).get('proxies'), dict)), ('connections', isinstance(results.get('connections', {}).get('connections'), list))]:
        if part in results and not valid:
            out['errors'].append({'part': part, 'reason': '控制接口响应缺少所需字段或格式不受支持。'})
    out['status'] = 'ok' if out['mode'] and len(results)==3 and not out['errors'] else 'partial' if results else 'unknown'
    out['reason'] = '已读取当前模式、策略组选择及连接快照。' if out['status']=='ok' else '部分信息未取得，详见分项原因。'
    return out


def verify_owner(endpoint, app):
    """Only send saved controller credentials to the expected local application."""
    port = urlsplit(endpoint).port
    try:
        output = subprocess.run(['/usr/sbin/lsof', '-nP', '-iTCP:' + str(port), '-sTCP:LISTEN', '-F', 'c'], capture_output=True, text=True, timeout=2).stdout
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError('controller_owner_unknown')
    owners = [line[1:].lower() for line in output.splitlines() if line.startswith('c')]
    expected = ('stash',) if app == 'Stash' else ('clash', 'mihomo', 'verge')
    if not owners or any(not any(name in owner for name in expected) for owner in owners):
        raise ValueError('controller_owner_unknown')


def collect_proxy_runtime(home=None):
    home=Path(home or Path.home())
    clients=[]
    try:
        processes=subprocess.run(['/bin/ps','-axo','comm'],capture_output=True,text=True,timeout=2).stdout.lower()
    except (OSError,subprocess.TimeoutExpired): processes=''
    stash=home/'Library/Group Containers/group.ws.stash.app/Library/Preferences/group.ws.stash.app.plist'
    if 'stashtunnel' in processes or stash.exists():
        try:
            settings=plistlib.loads(stash.read_bytes())
            secret=settings.get('stash-device-secret','')
            if not isinstance(secret,str): secret=''
            verify_owner('http://127.0.0.1:9090', 'Stash')
            clients.append(snapshot('Stash','http://127.0.0.1:9090',secret))
        except (OSError,ValueError,plistlib.InvalidFileException):
            clients.append({'app':'Stash','status':'unknown','mode':'','groups':[],'connections':[],'reason':'未能确认 Stash 的本机 9090 控制端口或读取其认证偏好；可能未启用控制、端口已改变、权限不足或使用不同版本。未向不明服务发送密钥。','manual_steps':MANUAL['Stash']})
    clash=home/'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml'
    if clash.exists() or 'clash-verge' in processes:
        try:
            config={}
            if clash.stat().st_size>LIMIT: raise ValueError('large')
            for line in clash.read_text().splitlines():
                m=re.match(r'^(external-controller|secret):\s*(.*)$',line)
                if m: config[m[1]]=scalar(m[2])
            endpoint=loopback_endpoint(config.get('external-controller',''))
            verify_owner(endpoint, 'Clash Verge Rev')
            clients.append(snapshot('Clash Verge Rev',endpoint,config.get('secret','')))
        except (OSError,ValueError):
            clients.append({'app':'Clash Verge Rev','status':'unknown','mode':'','groups':[],'connections':[],'reason':'未找到受支持的本机 HTTP 控制地址；可能仅运行辅助服务，或使用 Unix socket／非本机地址。本工具未更改配置。','manual_steps':MANUAL['Clash Verge Rev']})
    if 'shadowrocket' in processes:
        clients.append({'app':'Shadowrocket','status':'unsupported','mode':'','groups':[],'connections':[],'reason':'尚未适配此软件的本机控制接口。','manual_steps':MANUAL['Shadowrocket']})
    return {'captured_at':datetime.now().astimezone().isoformat(timespec='seconds'),'clients':clients,'limitations':['策略组的当前选择不等于所有网站实际使用的出口；请结合对应连接的代理链。','连接快照只覆盖读取时接口返回的连接，已结束的短连接可能未出现；空列表不能证明没有命中规则。','仅读取模式、策略组选择和连接摘要；不读取节点服务器配置、订阅、请求头或请求体。']}
