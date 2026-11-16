import html
import ipaddress
import json
import re
import zipfile
from datetime import datetime
from pathlib import Path


class Redactor:
    """Per-export stable aliases retain correlation without exporting device identifiers."""
    def __init__(self):
        self.aliases = {}

    def alias(self, value, kind):
        key = (kind, value)
        if key not in self.aliases:
            n = 1 + sum(k[0] == kind for k in self.aliases)
            self.aliases[key] = f'[{kind}-{n}]'
        return self.aliases[key]

    def text(self, value):
        s = str(value).replace(str(Path.home()), '[用户目录]')
        s = re.sub(r'/Users/[^/\s\"\']+', '[用户目录]', s)
        # Never export URL credentials or signed URL/query data, including PAC URLs.
        s = re.sub(r'(?i)(https?|socks5h?|ftp)://[^\s/]+@', r'\1://[凭据已移除]@', s)
        s = re.sub(r'(https?://[^\s?\#\"<>]+)[?#][^\s\"<>]*', r'\1[参数已移除]', s)
        s = re.sub(r'(?i)((?:authorization|proxy-authorization|cookie|set-cookie|token|secret|password|api[_-]?key)\s*[:=]\s*)[^\r\n]+', r'\1[已移除]', s)
        s = re.sub(r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', lambda m: self.alias(m[0], '邮箱'), s, flags=re.I)
        s = re.sub(r'(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b', lambda m: self.alias(m[0], 'MAC'), s)
        s = re.sub(r'(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b', lambda m: self.alias(m[0], 'UUID'), s)
        def ip(m):
            value = m[0]
            try:
                addr = ipaddress.ip_address(value.split('%')[0])
            except ValueError:
                return value
            if addr.is_loopback or addr.is_unspecified:
                return value
            if addr.version == 4 and addr in ipaddress.ip_network('198.18.0.0/15'):
                kind = '198.18/15测试网段IP'
            else:
                kind = ('局域网' if addr.is_private else '公网') + ('IPv6' if addr.version == 6 else 'IP')
            return self.alias(value, kind)
        s = re.sub(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])', ip, s)
        s = re.sub(r'(?<![\w:])(?:[a-fA-F0-9]{0,4}:){2,}[a-fA-F0-9]{0,4}(?:%[\w]+)?(?![\w:])', ip, s)
        s = re.sub(r'(?i)\b[\w-]+\.local\b', lambda m: self.alias(m[0], '本机域名'), s)
        return s

    def clean(self, obj):
        if isinstance(obj, dict):
            return {k: '[已移除]' if re.fullmatch(r'(?i)(?:password|passwd|token|secret|authorization|proxy-authorization|cookie|api[_-]?key|access_token|refresh_token|client_secret)', k) else self.clean(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.clean(v) for v in obj]
        return self.text(obj) if isinstance(obj, str) else obj


def markdown(data):
    samples = data.get('samples', [])
    events = data.get('events', [])
    lines = ['# Network Lens 网络求助报告', '',
             '此报告由本机只读检查生成；没有修改代理、DNS 或路由。时间为带时区的本机采集时间。',
             '地址、MAC、用户目录和常见凭据已替换；自定义域名、日志自由文本可能仍有敏感内容，转发前请浏览核对。', '']
    if not samples:
        lines += ['没有完成的采样；请先运行一次检查。']
        return '\n'.join(lines)
    first, last = samples[0], samples[-1]
    lines += [f"观察范围：{first['timestamp']} 至 {last['timestamp']}；共 {len(samples)} 次完成采样。", '',
              '网页与文字报告展示全部检查的简要结果，原始命令输出仅附最后一次；ZIP 中 evidence.json 保留全部检查数据。', '', '## 可直接复制的求助描述', '',
              '我在 macOS 上遇到网络不稳定。以下是工具采集的现象，请按证据区分本地接口、DNS、隧道、应用层代理、TLS 和目标服务问题，给出逐步验证方法，并说明每一步预期结果与恢复方式。',
              '我实际遇到的问题／应用／操作：〔请补充〕',
              f"最新观察：{last['summary']['title']}。{last['summary'].get('detail','')}",
              '测试中的“无应用层代理”仍可能经过 VPN/TUN 或按进程代理，不能据此证明物理直连。收到 HTTP 状态码只证明该请求收到了 HTTP 响应，不能证明登录或业务可用。', '', '## 最新状态', '']
    assessment = last.get('assessment', {})
    if assessment:
        lines += ['检查对象：' + assessment.get('scope', ''), '', '## 建议先做什么', '']
        for issue in assessment.get('issues', []):
            lines += ['### ' + issue['title'], '已观察到：' + issue.get('observed', ''), issue.get('meaning', '')]
            for index, step in enumerate(issue.get('steps', []), 1):
                lines += [f"{index}. {step.get('action', '')}", '   判断方法：' + step.get('expected', '')]
            if issue.get('search_terms'):
                lines.append('搜索关键词：' + issue['search_terms'])
            lines.append('')
        lines += ['## 本机配置明细', '']
    for fact in last.get('facts', []):
        lines += [f"- {fact['label']}：{fact['value']}。{fact.get('explanation','')}"]
    lines += ['', '## 判断与下一步', '']
    for f in last.get('findings', []):
        lines += [f"### {f['title']}", f"证据：{f.get('evidence','')}", f"解释：{f.get('explanation','')}",
                  f"下一步操作：{f.get('next_step','')}", f"搜索词：{f.get('search','')}", '']
    lines += ['## 变化与人工标记', '']
    lines += [f"- {e['timestamp']} · {e['title']}：{e.get('detail','')}" for e in events] or ['没有记录到变化或人工标记；这不代表采样间隔内绝无波动。']
    lines += ['', '## 每次网站测试', '']
    for sample in samples:
        lines += [f"### {sample['timestamp']}", sample['summary']['title']]
        for p in sample.get('probes', []):
            lines += [f"- {p.get('target')} / {p.get('label',p.get('route'))}：{p.get('status')}，HTTP {p.get('http_code','—')}，{p.get('latency_ms','—')} ms；{p.get('detail','')}"]
        lines.append('')
    lines += ['## 最新原始证据（已脱敏）', '']
    for e in last.get('evidence', []):
        lines += [f"### {e['label']} · {e.get('status','')}", f"命令：{e.get('command','')}", '```text',
                  str(e.get('output','')).replace('```', "'''"), str(e.get('error','')).replace('```', "'''"), '```', '']
    lines += ['## 采集限制', '',
              '- 普通用户权限可见范围有限；未取得的证据保留为未知，未自动申请管理员权限。',
              '- 不抓取数据包，不读取浏览器历史、Cookie、钥匙串或代理订阅；不保证拿到各代理 App 的内部规则与命中日志。',
              '- 系统代理、终端环境变量、PAC、TUN 和应用自有代理可同时影响路径；本工具的 curl 结果不能代表所有应用。',
              '- 睡眠、应用退出或采样间隔可能造成观察空档；变化时间指首次观察到变化的时间。',
              '- HTTP 403、401、429、5xx 与 DNS、TCP、TLS 失败分别呈现，不能仅凭状态码判断封锁或故障原因。',
              '- ZIP 中 evidence.json 包含全部采样证据；此 Markdown 的原始证据仅展示最后一次。',
              '', '实现依据：[curl 官方选项说明](https://curl.se/docs/manpage.html)。']
    return '\n'.join(lines)


def html_report(data, md):
    def esc(value):
        return html.escape(str(value if value is not None else '—'))
    samples = data.get('samples', [])
    last = samples[-1] if samples else None
    content = ['<header><h1>网络诊断报告</h1><p>本机采集 · 已做常见字段脱敏</p><p>本报告列出全部检查的简要结果，原始命令输出仅附最后一次。ZIP 中 evidence.json 保留全部检查数据。</p></header>']
    if not last:
        content.append('<p>没有完成的采样。</p>')
    else:
        content.append('<section><h2>'+esc(last['summary']['title'])+'</h2><p>'+esc(last['summary'].get('detail',''))+'</p><p>'+esc(samples[0]['timestamp'])+' 至 '+esc(last['timestamp'])+' · '+str(len(samples))+' 次检查</p></section>')
        content.append('<section><h2>求助时请补充</h2><p>出现问题的应用、具体操作、报错时间，以及最近修改过的设置。请求协助者根据下列证据给出逐步验证方法、预期结果和恢复方法。</p></section>')
        assessment = last.get('assessment', {})
        if assessment:
            content.append('<section><h2>建议先做什么</h2><p>'+esc(assessment.get('scope',''))+'</p>')
            for issue in assessment.get('issues', []):
                content.append('<article><h3>'+esc(issue['title'])+'</h3><p>'+esc(issue.get('observed',''))+'</p><p>'+esc(issue.get('meaning',''))+'</p><ol>')
                for step in issue.get('steps', []):
                    content.append('<li>'+esc(step.get('action',''))+'<p>'+esc(step.get('expected',''))+'</p></li>')
                content.append('</ol>')
                if issue.get('search_terms'):
                    content.append('<p>搜索关键词：<code>'+esc(issue['search_terms'])+'</code></p>')
                content.append('</article>')
            content.append('</section>')
        content.append('<section><h2>本机状态</h2><table><tbody>')
        for f in last.get('facts',[]):
            content.append('<tr><th>'+esc(f['label'])+'</th><td>'+esc(f['value'])+'<details><summary>解释</summary><p>'+esc(f.get('explanation',''))+'</p></details></td></tr>')
        content.append('</tbody></table></section><section><h2>检查发现</h2>')
        for f in last.get('findings',[]):
            content.append('<article><h3>'+esc(f['title'])+'</h3><p>'+esc(f.get('evidence',''))+'</p><p>'+esc(f.get('explanation',''))+'</p><p><strong>下一步操作：</strong>'+esc(f.get('next_step',''))+'</p><p>搜索词：<code>'+esc(f.get('search',''))+'</code></p></article>')
        content.append('</section><section><h2>变化与备注</h2>')
        for e in data.get('events',[]):
            content.append('<article><time>'+esc(e['timestamp'])+'</time><h3>'+esc(e['title'])+'</h3><p>'+esc(e.get('detail',''))+'</p></article>')
        if not data.get('events'): content.append('<p>没有记录到变化或人工标记。</p>')
        content.append('</section><section><h2>网站测试</h2>')
        for sample in samples:
            content.append('<h3>'+esc(sample['timestamp'])+'</h3><div class="table-scroll"><table><thead><tr><th>目标</th><th>代理设置</th><th>结果</th><th>耗时</th></tr></thead><tbody>')
            for probe in sample.get('probes',[]):
                content.append('<tr><td>'+esc(probe.get('target'))+'</td><td>'+esc(probe.get('label'))+'</td><td>'+esc(probe.get('http_code') or probe.get('status'))+'<details><summary>详情</summary><p>'+esc(probe.get('detail',''))+'</p></details></td><td>'+esc(probe.get('latency_ms'))+' ms</td></tr>')
            content.append('</tbody></table></div>')
        content.append('</section><section><h2>最后一次检查的原始信息</h2>')
        for e in last.get('evidence',[]):
            content.append('<details><summary>'+esc(e['label'])+' · '+esc(e.get('status',''))+'</summary><p><code>'+esc(e.get('command',''))+'</code></p><pre>'+esc(e.get('output',''))+'\n'+esc(e.get('error',''))+'</pre></details>')
        content.append('</section>')
    content.append('<footer><h2>阅读与分享说明</h2><p>未指定应用层代理的测试仍可能经过 VPN/TUN。HTTP 响应只证明该请求收到回应，应用登录和业务功能需要另行检查。系统权限、睡眠和采样间隔会限制记录范围。</p><p>本报告没有修改网络设置，也没有自动上传数据。IP、MAC、用户目录等已替换为代号；公司域名、设备名称和备注可能仍可识别身份，分享前请核对。ZIP 中的 evidence.json 包含全部采样证据。</p></footer>')
    style = 'body{margin:0;background:#f4f5f6;color:#20262b;font:15px/1.7 system-ui,-apple-system,sans-serif}main{max-width:1080px;margin:24px auto;background:white;padding:32px}header{border-bottom:2px solid #243f36;padding-bottom:16px}h1{font-size:27px;margin:0}h2{font-size:20px;margin:0 0 12px}h3{font-size:16px;margin:0 0 8px}p{margin:8px 0}header p,time,footer{color:#505c63}section{padding:24px 0;border-bottom:1px solid #dce0e2}article{padding:12px 0}table{border-collapse:collapse;width:100%;text-align:left;font-size:14px}td,th{padding:10px;border-bottom:1px solid #e0e3e4;vertical-align:top;overflow-wrap:anywhere}th{font-weight:600}tbody th{width:25%}summary{cursor:pointer;color:#235642;padding:8px 0}details{margin:4px 0}pre{background:#f3f5f6;padding:14px;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.6 ui-monospace,monospace}code{overflow-wrap:anywhere}footer{padding-top:24px}.table-scroll{overflow:auto}@media(max-width:600px){main{margin:0;padding:20px}table{min-width:500px}section>table{min-width:0}}@media print{body{background:white}main{margin:0;padding:0;max-width:none}details{break-inside:avoid}}'
    return '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>网络诊断报告</title><style>'+style+'</style><main>'+''.join(content)+'</main></html>'


def export_report(data, directory, fmt='zip'):
    if fmt not in ('zip', 'md', 'html'):
        raise ValueError('导出格式必须是 zip、md 或 html')
    clean = Redactor().clean(data)
    md = markdown(clean)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    name = 'NetworkLens-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    dest = directory / f'{name}.{fmt}'
    if fmt == 'zip':
        with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('先读我.txt', '先打开 report.html 或 求助报告.md；evidence.json 含全部采样。全部文件可离线读取。已做常见字段脱敏，分享前仍请检查域名、设备名与日志自由文本。\n')
            z.writestr('求助报告.md', md)
            z.writestr('report.html', html_report(clean, md))
            z.writestr('evidence.json', json.dumps(clean, ensure_ascii=False, indent=2))
    else:
        dest.write_text(md if fmt == 'md' else html_report(clean, md), encoding='utf-8')
    dest.chmod(0o600)
    return dest
