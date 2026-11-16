import copy
import json
import os
import re
import secrets
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from .report import export_report


def now():
    return datetime.now().astimezone().isoformat(timespec='seconds')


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


def present_sample(sample):
    """Apply current explanations to legacy evidence without rewriting saved files."""
    from .diagnosis import assess
    result = copy.deepcopy(sample)
    result['assessment'] = assess(result)
    result['summary'] = {**result.get('summary', {}),
                         'title': result['assessment']['title'],
                         'level': result['assessment']['level'],
                         'detail': result['assessment']['explanation']}
    return result


def present_history(result):
    result = copy.deepcopy(result)
    result['samples'] = [present_sample(s) for s in result.get('samples', [])]
    return result


class Manager:
    def __init__(self, directory=None, collector=None):
        if collector is None:
            from .collector import collect
            collector = collect
        self.collector = collector
        self.directory = Path(directory or Path.home() / 'Library/Application Support/NetworkLens')
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.directory.chmod(0o700)
        (self.directory / 'sessions').mkdir(exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.busy = False
        self.monitoring = False
        self.interval = 30
        self.duration = 600
        self.deadline = 0
        self.error = ''
        self.samples = []
        self.events = []
        self.session_id = None
        self.stop_event = threading.Event()
        self.worker = None
        self.monitor_thread = None
        self._session_meta = {}
        self._share_reviews = {}
        self._new_session()

    def _new_session(self):
        self.session_id = datetime.now().strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:8]
        self.samples, self.events = [], []
        self.started = now()

    def _path(self, session=None):
        session = session or self.session_id
        if not re.fullmatch(r'\d{8}-\d{6}-[a-f0-9]{8}', session):
            raise ValueError('无效的记录编号')
        return self.directory / 'sessions' / (session + '.jsonl')

    def _append(self, kind, data):
        path = self._path()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, 'a', encoding='utf-8') as f:
            f.write(json.dumps({'kind': kind, 'data': data}, ensure_ascii=False) + '\n')
            f.flush()
            os.fsync(f.fileno())

    def _event(self, title, detail=''):
        e = dict(timestamp=now(), title=title, detail=detail)
        self._append('event', e)
        self.events.append(e)

    def note(self, text):
        text = str(text).strip()
        if not text or len(text) > 500:
            raise ValueError('标记请输入 1–500 个字')
        with self.lock:
            self._event('人工标记', text)

    @staticmethod
    def options(options):
        from .collector import validate_target, validate_proxy
        opts = dict(options or {})
        targets = opts.get('targets') or None
        if targets is not None:
            if not isinstance(targets, list) or not 1 <= len(targets) <= 3:
                raise ValueError('请填写 1–3 个目标网址')
            targets = [validate_target(t) for t in targets]
        proxy = opts.get('extra_proxy', '') or ''
        if proxy:
            proxy = validate_proxy(proxy)
        return dict(targets=targets, extra_proxy=proxy, include_logs=bool(opts.get('include_logs', False)))

    def collect(self, options=None):
        opts = self.options(options)
        with self.lock:
            if self.busy or self.monitoring:
                raise ValueError('当前检查或持续观察尚未结束，请等待或停止观察')
            self._launch(opts)

    def _launch(self, opts):
        self.busy = True
        self.error = ''
        self.worker = threading.Thread(target=self._collect, args=(copy.deepcopy(opts),), daemon=True)
        self.worker.start()

    def _collect(self, opts):
        try:
            sample = self.collector(**opts)
            with self.lock:
                previous = self.samples[-1] if self.samples else None
                self._append('sample', sample)
                self.samples.append(sample)
                if previous:
                    before, after = previous.get('fingerprint', {}), sample.get('fingerprint', {})
                    changes = [k for k in sorted(before.keys() | after.keys()) if before.get(k) != after.get(k)]
                    if changes:
                        detail = '；'.join(describe_change(k, before.get(k), after.get(k)) for k in changes)
                        self._event('状态变化', detail[:5000])
                    elapsed = datetime.fromisoformat(sample['timestamp']) - datetime.fromisoformat(previous['timestamp'])
                    if self.monitoring and elapsed.total_seconds() > self.interval * 2 + 20:
                        self._event('采样空档', f'两次完成采样的时间相差 {int(elapsed.total_seconds())} 秒，可能发生了睡眠或耗时检查。')
        except Exception as exc:
            with self.lock:
                self.error = f'采集或保存失败：{type(exc).__name__}: {exc}。已有记录仍保留。'
        finally:
            with self.lock:
                self.busy = False

    def start(self, options=None):
        options = options or {}
        opts = self.options(options)
        interval, duration = int(options.get('interval', 30)), int(options.get('duration', 600))
        if not 15 <= interval <= 300 or not 60 <= duration <= 3600:
            raise ValueError('采样间隔需为 15–300 秒，观察时长需为 60–3600 秒')
        with self.lock:
            if self.busy or self.monitoring:
                raise ValueError('已有检查在运行')
            self._new_session()
            self.interval, self.duration = interval, duration
            self.deadline = time.monotonic() + duration
            self.stop_event = threading.Event()
            event = self.stop_event
            self._event('开始观察', f'目标间隔 {interval} 秒，最长 {duration} 秒；采集超过间隔时顺延，不重叠运行。')
            self.monitoring = True
            self.monitor_thread = threading.Thread(target=self._monitor, args=(opts,event), daemon=True)
            self.monitor_thread.start()

    def _monitor(self, opts, event):
        next_run = time.monotonic()
        try:
            while not event.is_set() and time.monotonic() < self.deadline:
                with self.lock:
                    if not self.busy and time.monotonic() >= next_run:
                        self._launch(opts)
                        next_run = time.monotonic() + self.interval
                event.wait(0.25)
        finally:
            with self.lock:
                # A stop can be followed by a new monitor; do not mutate the new one.
                if event is self.stop_event:
                    self.monitoring = False
                    try:
                        self._event('观察已停止', '已停止安排新采样；已开始的检查将在命令时限内完成。' if self.busy else '记录已保存在本机。')
                    except OSError as exc:
                        self.error = f'停止事件保存失败：{exc}'

    def stop(self):
        self.stop_event.set()
        thread = self.monitor_thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=2)

    def history(self, session=None):
        with self.lock:
            if session is None or session == self.session_id:
                return present_history(dict(session_id=self.session_id, samples=self.samples, events=self.events))
        path = self._path(session)
        result = dict(session_id=session, samples=[], events=[], warnings=[])
        with path.open(encoding='utf-8') as f:
            for line in f:
                try:
                    row = json.loads(line)
                    if row['kind'] == 'sample':
                        result['samples'].append(row['data'])
                    elif row['kind'] == 'event':
                        result['events'].append(row['data'])
                except (ValueError, KeyError):
                    result['warnings'].append('发现未完成的记录行，已跳过；可能曾异常退出。')
        return present_history(result)

    def sessions(self):
        result = []
        for p in sorted((self.directory / 'sessions').glob('*.jsonl'), reverse=True):
            stamp = p.stat().st_mtime_ns
            cached = self._session_meta.get(p.stem)
            if cached and cached[0] == stamp:
                result.append(cached[1])
                continue
            count, attention_count, started, ended, kind, latest = 0, 0, '', '', 'check', None
            targets, search_parts = [], []
            with p.open(encoding='utf-8') as f:
                for line in f:
                    try:
                        row = json.loads(line)
                        data = row['data']
                        stamp_text = data.get('timestamp', '')
                        if not started:
                            started = stamp_text
                        ended = stamp_text or ended
                        if row['kind'] == 'sample':
                            count += 1
                            latest = data
                            shown = present_sample(data)
                            if shown['summary']['level'] in ('warn', 'error'):
                                attention_count += 1
                            search_parts.append(shown['summary']['title'])
                            for issue in shown['assessment']['issues']:
                                search_parts.extend([issue.get('title', ''), issue.get('search_terms', '')])
                            for probe in data.get('probes', []):
                                target = probe.get('target')
                                if target and target not in targets:
                                    targets.append(target)
                        elif row['kind'] == 'event':
                            if data.get('title') == '开始观察': kind = 'observation'
                            if data.get('title') == '人工标记': search_parts.append(data.get('detail', ''))
                    except (ValueError, KeyError, TypeError, AttributeError):
                        continue
            presented = present_sample(latest) if latest else {}
            summary = presented.get('summary', {'title': '尚无完成的检查', 'level': 'unknown'})
            issues = [i for i in presented.get('assessment', {}).get('issues', []) if i.get('id') != 'app_check']
            headline = summary['title']
            if issues:
                issue = issues[0]
                issue_targets = issue.get('targets') or []
                domain = urlsplit(issue_targets[0]).hostname if issue_targets else ''
                headline = (domain + ' · ' if domain else '') + issue.get('title', headline)
            info = dict(id=p.stem, started=started, ended=ended, count=count,
                        kind=kind, summary=summary, headline=headline, targets=targets, attention_count=attention_count, search_text='\n'.join(dict.fromkeys(search_parts)))
            self._session_meta[p.stem] = (stamp, info)
            result.append(info)
        return result

    def state(self):
        with self.lock:
            return copy.deepcopy(dict(busy=self.busy, monitoring=self.monitoring, interval=self.interval,
                duration=self.duration, remaining=max(0, int(self.deadline-time.monotonic())) if self.monitoring else 0,
                error=self.error, samples=[present_sample(s) for s in self.samples[-300:]], events=self.events[-1000:],
                sessions=self.sessions(), session_id=self.session_id, data_dir=str(self.directory)))

    def prepare_share(self, session_id=None, options=None):
        """Freeze the selected period so exported content matches the reviewed preview."""
        from .report import share_preview
        snapshot = self.history(session_id)
        if not snapshot.get('samples'):
            raise ValueError('请先完成一次检查，再生成搜索或求助资料。')
        choices = copy.deepcopy({} if options is None else options)
        preview = share_preview(snapshot, choices)
        review_id = secrets.token_urlsafe(24)
        with self.lock:
            moment = time.monotonic()
            self._share_reviews = {key: value for key, value in self._share_reviews.items()
                                   if moment - value['created'] < 900}
            while len(self._share_reviews) >= 4:
                del self._share_reviews[next(iter(self._share_reviews))]
            self._share_reviews[review_id] = dict(data=snapshot, options=choices, created=moment)
        return {**preview, 'review_id': review_id}

    def export(self, session_id=None, fmt='zip', options=None, review_id=None, reviewed=False):
        if review_id:
            if reviewed is not True:
                raise ValueError('请先核对分享预览，再确认保存。')
            with self.lock:
                review = self._share_reviews.get(review_id)
                if review is None or time.monotonic() - review['created'] >= 900:
                    raise ValueError('分享预览已过期，请重新生成并核对。')
                if session_id and session_id != review['data'].get('session_id'):
                    raise ValueError('所选记录已改变，请重新生成分享预览。')
                snapshot, choices = copy.deepcopy(review['data']), copy.deepcopy(review['options'])
            return export_report(snapshot, self.directory / 'exports', fmt, choices)
        if options:
            raise ValueError('自定义分享内容需要先生成预览并确认。')
        # CLI / older integrations receive the minimum-data, redacted default profile.
        return export_report(self.history(session_id), self.directory / 'exports', fmt)

    def close(self):
        self.stop()
        worker = self.worker
        if worker and worker.is_alive():
            worker.join(timeout=25)
