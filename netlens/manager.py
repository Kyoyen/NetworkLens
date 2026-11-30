import copy
import fcntl
import json
import os
import re
import secrets
import tempfile
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit
from .report import export_report, reject_credentials, validate_manual_proxy


DEFAULT_PREFS = dict(targets=None, extra_proxy='', include_logs=False, interval=30, duration=600)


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
        self.prefs = self._load_prefs()
        self.interval = self.prefs['interval']
        self.duration = self.prefs['duration']
        self.deadline = 0
        self.error = ''
        self.samples = []
        self.events = []
        self.session_id = None
        self.stop_event = threading.Event()
        self.worker = None
        self.monitor_thread = None
        self._monitor_options = None
        self._session_lock_fd = None
        self._session_meta = {}
        self._share_reviews = {}
        self._new_session()

    def _new_session(self):
        self.session_id = datetime.now().strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:8]
        self.samples, self.events = [], []
        self.manual_proxy = {}
        self._session_written = False
        self.started = now()

    def _path(self, session=None):
        session = self.session_id if session is None else session
        if not isinstance(session, str) or not re.fullmatch(r'[0-9]{8}-[0-9]{6}-[a-f0-9]{8}', session):
            raise ValueError('无效的记录编号')
        return self.directory / 'sessions' / (session + '.jsonl')

    @staticmethod
    def _acquire_session_lock(path):
        while True:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                # A previous holder may have unlinked this file before we locked it.
                if os.path.samestat(os.fstat(fd), path.stat()):
                    return fd
            except BlockingIOError as exc:
                os.close(fd)
                raise ValueError('另一实例正在检查或持续观察，请等待写入结束后再操作此记录。') from exc
            except FileNotFoundError:
                pass
            except BaseException:
                os.close(fd)
                raise
            os.close(fd)

    @staticmethod
    def _release_session_lock(path, fd):
        try:
            # Finish all record writes before removing the lock, while still holding it.
            path.unlink(missing_ok=True)
        finally:
            os.close(fd)

    def _release_session_lock_if_idle(self):
        if not self.busy and not self.monitoring and self._session_lock_fd is not None:
            fd, self._session_lock_fd = self._session_lock_fd, None
            self._release_session_lock(self._path().with_suffix('.lock'), fd)

    def _lock_session_for_write(self):
        if self._session_lock_fd is not None:
            return
        path = self._path()
        self._session_lock_fd = self._acquire_session_lock(path.with_suffix('.lock'))
        if (self._session_written or self.samples or self.events) and not path.exists():
            self._release_session_lock_if_idle()
            self._new_session()
            self._session_lock_fd = self._acquire_session_lock(self._path().with_suffix('.lock'))

    def _append(self, kind, data):
        path = self._path()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._session_written = True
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
            self._lock_session_for_write()
            try:
                self._event('人工标记', text)
            finally:
                self._release_session_lock_if_idle()

    def set_manual_proxy(self, data):
        manual = validate_manual_proxy(data)
        with self.lock:
            self._lock_session_for_write()
            try:
                self._append('manual_proxy', {'timestamp': now(), 'manual_proxy': manual})
                self.manual_proxy = manual if any(manual.values()) else {}
                self._invalidate_share_reviews(self.session_id)
            finally:
                self._release_session_lock_if_idle()

    def _invalidate_share_reviews(self, session_id):
        self._share_reviews = {key: review for key, review in self._share_reviews.items()
                               if review['data']['session_id'] != session_id}

    @staticmethod
    def options(options):
        from .collector import validate_target, validate_proxy
        opts = dict(options or {})
        targets = opts.get('targets')
        if targets == []:
            targets = None
        if targets is not None:
            if not isinstance(targets, list) or not 1 <= len(targets) <= 3:
                raise ValueError('请填写 1–3 个目标网址')
            targets = [validate_target(t) for t in targets]
            for target in targets:
                reject_credentials(target, url=True)
        proxy = opts.get('extra_proxy', '')
        logs = opts.get('include_logs', False)
        if not isinstance(proxy, str) or type(logs) is not bool:
            raise ValueError('代理地址需为文字，日志选项需为布尔值。')
        return dict(targets=targets, extra_proxy=validate_proxy(proxy), include_logs=logs)

    @classmethod
    def _validated_prefs(cls, options, baseline):
        if options is not None and (not isinstance(options, dict) or options.keys() - DEFAULT_PREFS.keys()):
            raise ValueError('检查设置包含无效字段。')
        prefs = {**baseline, **(options or {})}
        result = cls.options(prefs)
        for key, minimum, maximum in (('interval', 15, 300), ('duration', 60, 3600)):
            value = prefs[key]
            if isinstance(value, str) and re.fullmatch(r'[0-9]{1,4}', value.strip()):
                value = int(value)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError('采样间隔需为 15–300 秒，观察时长需为 60–3600 秒。')
            result[key] = value
        return result

    def _load_prefs(self):
        try:
            saved = json.loads((self.directory / 'prefs.json').read_text(encoding='utf-8'))
            return self._validated_prefs(saved, DEFAULT_PREFS)
        except (OSError, ValueError):
            return DEFAULT_PREFS.copy()

    def _save_prefs(self, prefs):
        path = self.directory / 'prefs.json'
        try:
            if not path.is_symlink() and path.is_file() and path.stat().st_mode & 0o777 == 0o600:
                saved = json.loads(path.read_text(encoding='utf-8'))
                if saved == prefs and self._validated_prefs(saved, DEFAULT_PREFS) == prefs:
                    self.prefs = prefs
                    return
        except (OSError, ValueError):
            pass
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.directory, prefix='.prefs-', delete=False) as f:
                temporary = Path(f.name)
                json.dump(prefs, f, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            temporary.replace(path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        self.prefs = prefs

    def set_prefs(self, options):
        with self.lock:
            self._save_prefs(self._validated_prefs(options, self.prefs))

    def collect(self, options=None, *, save_prefs=True):
        with self.lock:
            if self.busy or self.monitoring:
                raise ValueError('当前检查或持续观察尚未结束，请等待或停止观察')
            if type(save_prefs) is not bool:
                raise ValueError('是否保存检查设置需为布尔值。')
            prefs = self._validated_prefs(options, self.prefs)
            if save_prefs:
                self._save_prefs(prefs)
            self._launch(prefs)

    def _launch(self, opts):
        collector_opts = {key: opts[key] for key in ('targets', 'extra_proxy', 'include_logs')}
        self.worker = threading.Thread(target=self._collect, args=(copy.deepcopy(collector_opts),), daemon=True)
        self._lock_session_for_write()
        self.busy = True
        self.error = ''
        try:
            self.worker.start()
        except BaseException:
            self.busy = False
            self._release_session_lock_if_idle()
            raise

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
                self._release_session_lock_if_idle()

    def start(self, options=None):
        with self.lock:
            if self.busy or self.monitoring:
                raise ValueError('已有检查在运行')
            prefs = self._validated_prefs(options, self.prefs)
            interval, duration = prefs['interval'], prefs['duration']
            self._save_prefs(prefs)
            self._new_session()
            self.interval, self.duration = interval, duration
            self.deadline = time.monotonic() + duration
            self.stop_event = threading.Event()
            event = self.stop_event
            self._session_lock_fd = self._acquire_session_lock(self._path().with_suffix('.lock'))
            try:
                self._event('开始观察', f'目标间隔 {interval} 秒，最长 {duration} 秒；采集超过间隔时顺延，不重叠运行。')
                self._monitor_options = prefs
                self.monitoring = True
                self.monitor_thread = threading.Thread(target=self._monitor, args=(prefs,event), daemon=True)
                self.monitor_thread.start()
            except BaseException:
                self.monitoring = False
                self._release_session_lock_if_idle()
                raise

    def _monitor(self, opts, event):
        next_run = time.monotonic()
        try:
            while not event.is_set() and time.monotonic() < self.deadline:
                with self.lock:
                    if not event.is_set() and not self.busy and next_run <= time.monotonic() < self.deadline:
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
                    finally:
                        self._release_session_lock_if_idle()

    def stop(self):
        with self.lock:
            self.stop_event.set()
            thread = self.monitor_thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=2)

    def sample_now(self):
        with self.lock:
            if not self.monitoring or self.stop_event.is_set() or time.monotonic() >= self.deadline:
                raise ValueError('请先开始持续观察。')
            if self.busy:
                raise ValueError('当前正在采集，请等待完成后再补采。')
            self._launch(self._monitor_options)

    def history(self, session=None):
        with self.lock:
            if session is None or session == self.session_id:
                return present_history(dict(session_id=self.session_id, samples=self.samples, events=self.events,
                                            manual_proxy=self.manual_proxy))
            return self._read_history(session)

    def _read_history(self, session):
        path = self._path(session)
        result = dict(session_id=session, samples=[], events=[], warnings=[], manual_proxy={})
        with path.open(encoding='utf-8') as f:
            for line in f:
                try:
                    row = json.loads(line)
                    if row['kind'] == 'sample':
                        result['samples'].append(row['data'])
                    elif row['kind'] == 'event':
                        result['events'].append(row['data'])
                    elif row['kind'] == 'manual_proxy':
                        manual = validate_manual_proxy(row['data']['manual_proxy'])
                        result['manual_proxy'] = manual if any(manual.values()) else {}
                except (ValueError, KeyError, TypeError):
                    result['warnings'].append('发现未完成的记录行，已跳过；可能曾异常退出。')
        return present_history(result)

    def delete_session(self, session_id):
        if not isinstance(session_id, str):
            raise ValueError('无效的记录编号')
        path = self._path(session_id)
        with self.lock:
            current = session_id == self.session_id
            if current and (self.busy or self.monitoring):
                raise ValueError('请等待当前检查结束或停止持续观察，再删除当前记录。')
            lock_path = path.with_suffix('.lock')
            fd = self._acquire_session_lock(lock_path)
            try:
                path.unlink(missing_ok=current)
            finally:
                self._release_session_lock(lock_path, fd)
            self._session_meta.pop(session_id, None)
            self._invalidate_share_reviews(session_id)
            if current:
                self._new_session()

    def sessions(self):
        with self.lock:
            return self._sessions()

    def _sessions(self):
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
                sessions=self._sessions(), session_id=self.session_id, data_dir=str(self.directory),
                manual_proxy=self.manual_proxy, prefs=self.prefs))

    def prepare_share(self, session_id=None, options=None):
        """Freeze the selected period so exported content matches the reviewed preview."""
        from .report import share_preview
        review_id = secrets.token_urlsafe(24)
        with self.lock:
            snapshot = self.history(session_id)
            if not snapshot.get('samples'):
                raise ValueError('请先完成一次检查，再生成搜索或求助资料。')
            choices = copy.deepcopy({} if options is None else options)
            preview = share_preview(snapshot, choices)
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
                source_id = review['data'].get('session_id')
                if source_id and not self._path(source_id).exists():
                    self._share_reviews.pop(review_id, None)
                    raise ValueError('所选记录已被删除，无法导出。')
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
