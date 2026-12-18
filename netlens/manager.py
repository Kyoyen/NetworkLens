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
from . import reproduction as replay
from .collector import collect_reproduction, DEFAULT_TARGETS, MAX_TARGETS, PROBE_FINDING_TITLES, detect_local_proxies, probe_findings
from .diagnosis import annotate_system_paths, assess, assess_session, describe_change
from .remedies import remedies
from .report import export_report, reject_credentials, validate_manual_proxy


DEFAULT_PREFS = dict(targets=None, extra_proxy='', include_logs=False, interval=30, duration=600)
_OLD_DEFAULT_TARGETS = ['https://www.apple.com/', 'https://www.baidu.com/', 'https://chatgpt.com/']


def now():
    return datetime.now().astimezone().isoformat(timespec='seconds')


def present_sample(sample, session=None):
    """Apply current explanations to legacy evidence without rewriting saved files."""
    result = copy.deepcopy(sample)
    annotate_system_paths(result)
    if result.get('probes') and any(f.get('title') in PROBE_FINDING_TITLES for f in result.get('findings', [])):
        result['findings'] = [f for f in result['findings'] if f.get('title') not in PROBE_FINDING_TITLES]
        result['findings'].extend(probe_findings(result))
    result['assessment'] = assess(result)
    result['remedies'] = remedies(result, session)
    result['summary'] = {**result.get('summary', {}),
                         'title': result['assessment']['title'],
                         'level': result['assessment']['level'],
                         'detail': result['assessment']['explanation']}
    return result


def _present_samples(samples, session):
    # 会话级建议只附在最新一轮，避免把后来观察到的证据写进早期快照。
    return [present_sample(sample, session if i == len(samples) - 1 else None)
            for i, sample in enumerate(samples)]


def present_history(result):
    samples = result.get('samples', [])
    session = assess_session(samples, result.get('events', []))
    history = {k: copy.deepcopy(v) for k, v in result.items() if k != 'samples'}
    history['reproduction'] = replay.present(history.get('reproduction'), history.pop('_deadline', None))
    history['reproduction_history'] = [replay.present(case) for case in history.get('reproduction_history', [])]
    return {**history, 'samples': _present_samples(samples, session), 'session_assessment': session}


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
        self._proxy_lock = threading.Lock()
        self._proxy_cache = None
        self._proxy_cache_until = 0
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
        self.reproduction = None
        self.reproduction_history = []
        self._replay_deadline = 0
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
            if not isinstance(targets, list) or not 1 <= len(targets) <= MAX_TARGETS:
                raise ValueError(f'请填写 1–{MAX_TARGETS} 个目标网址')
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
            if isinstance(saved, dict) and not saved.pop('custom_targets', False) and saved.get('targets') == _OLD_DEFAULT_TARGETS:
                saved['targets'] = DEFAULT_TARGETS.copy()
            return self._validated_prefs(saved, DEFAULT_PREFS)
        except (OSError, ValueError):
            return DEFAULT_PREFS.copy()

    def _save_prefs(self, prefs):
        path = self.directory / 'prefs.json'
        stored = prefs.copy()
        # 用户升级后也可以主动选回旧三站；再次启动时应保留这次选择。
        if prefs['targets'] == _OLD_DEFAULT_TARGETS:
            stored['custom_targets'] = True
        try:
            if not path.is_symlink() and path.is_file() and path.stat().st_mode & 0o777 == 0o600:
                saved = json.loads(path.read_text(encoding='utf-8'))
                if saved == stored:
                    self.prefs = prefs
                    return
        except (OSError, ValueError):
            pass
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.directory, prefix='.prefs-', delete=False) as f:
                temporary = Path(f.name)
                json.dump(stored, f, ensure_ascii=False)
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

    def _record_attempt(self, case):
        # 只追加当前尝试的快照，避免重复保存此前所有轮次。
        row = {**case, 'attempts': case['attempts'][-1:], 'timestamp': replay.timestamp()}
        self._append('reproduction', row)
        if self.reproduction and case['started'] != self.reproduction['started'] and len(case['attempts']) == 1:
            self.reproduction_history.append(self.reproduction)
        self.reproduction = case
        self._invalidate_share_reviews(self.session_id)

    def _require_baseline(self):
        if self.busy or self.monitoring:
            raise ValueError('请等待当前检查或复现结束，或先停止持续观察。')
        if not self.samples or not self._path().exists():
            raise ValueError('请先完成一次检查。')

    def start_reproduction(self, data):
        values = replay.validate(data)
        with self.lock:
            self._require_baseline()
            self._lock_session_for_write()
            try:
                if not self.samples:
                    raise ValueError('原记录已删除，请重新检查。')
                case = replay.new_case(self.reproduction, values)
                case['references'] = replay.reference_sites(self.samples[-1], case['target'])
                self._feedback = threading.Event()
                self._replay_deadline = replay.elapsed_clock() + replay.WINDOW
                self.worker = threading.Thread(target=self._run_reproduction, daemon=True)
                self._record_attempt(case)
                self.error = ''
                self.busy = True
                self.worker.start()
            except BaseException:
                if self.reproduction and self.reproduction['status'] == 'running':
                    self.reproduction['status'] = 'cancelled'
                    self.reproduction['attempts'][-1].update(outcome='cancelled', ended=replay.timestamp())
                    try:
                        self._record_attempt(self.reproduction)
                    except OSError:
                        pass
                self.busy = False
                self._release_session_lock_if_idle()
                raise

    def _finish_running(self, values):
        case = copy.deepcopy(self.reproduction)
        case['attempts'][-1].update(values, ended=replay.timestamp())
        case['status'] = 'cancelled' if values['outcome'] == 'cancelled' else 'finishing'
        self._record_attempt(case)
        self._feedback.set()

    def finish_reproduction(self, data):
        values = replay.validate(data, feedback=True)
        with self.lock:
            case = self.reproduction
            if case and case['status'] == 'running':
                if replay.elapsed_clock() >= self._replay_deadline:
                    raise ValueError('本轮复现已超时，请重新开始。')
                self._finish_running(values)
                return
            self._require_baseline()
            if case or values['outcome'] not in ('success', 'occasional'):
                raise ValueError('请先开始复现。')
            self._lock_session_for_write()
            try:
                if not self.samples:
                    raise ValueError('原记录已删除，请重新检查。')
                case = replay.new_case(case, {})
                case['attempts'][-1].update(values, ended=case['started'])
                case['status'] = 'completed'
                self._record_attempt(case)
            finally:
                self._release_session_lock_if_idle()

    def _run_reproduction(self):
        try:
            while True:
                with self.lock:
                    case = self.reproduction
                    if case['status'] == 'cancelled':
                        return
                    if case['status'] == 'finishing':
                        phase = 'after'
                    elif replay.elapsed_clock() >= self._replay_deadline:
                        case['status'] = 'timeout'
                        case['attempts'][-1].update(outcome='timeout', ended=replay.timestamp())
                        self._record_attempt(case)
                        return
                    else:
                        phase = 'during' if case['attempts'][-1]['samples'] else 'before'
                sample = collect_reproduction(case['target'], phase, case['references'])
                with self.lock:
                    case = self.reproduction
                    if case['status'] == 'cancelled':
                        return
                    case['attempts'][-1]['samples'].append(sample)
                    if phase == 'after':
                        case['status'] = 'completed'
                    self._record_attempt(case)
                    if phase == 'after':
                        return
                next_sample = min(self._replay_deadline, replay.elapsed_clock() + replay.INTERVAL)
                # Event.wait 的相对超时可能在睡眠期间暂停，醒来后尽快复核截止时间。
                while (remaining := next_sample - replay.elapsed_clock()) > 0:
                    if self._feedback.wait(min(remaining, 0.25)):
                        break
        except Exception as exc:
            with self.lock:
                self.error = f'复现采样或保存失败（{type(exc).__name__}），已有记录仍保留。'
                case = self.reproduction
                if case['status'] == 'running':
                    case['status'] = 'cancelled'
                    case['attempts'][-1].update(outcome='cancelled', ended=replay.timestamp())
                elif case['status'] == 'finishing':
                    case['status'] = 'completed'
                try:
                    self._record_attempt(case)
                except OSError:
                    pass
        finally:
            with self.lock:
                self.busy = False
                self._release_session_lock_if_idle()

    def collect(self, options=None, *, save_prefs=True):
        with self.lock:
            if self.busy or self.monitoring:
                raise ValueError('当前检查或持续观察尚未结束，请等待或停止观察')
            if type(save_prefs) is not bool:
                raise ValueError('是否保存检查设置需为布尔值。')
            prefs = self._validated_prefs(options, self.prefs)
            if save_prefs:
                self._save_prefs(prefs)
            self._launch(prefs, reset_case=save_prefs)

    def _launch(self, opts, reset_case=False):
        collector_opts = {key: opts[key] for key in ('targets', 'extra_proxy', 'include_logs')}
        self.worker = threading.Thread(target=self._collect, args=(copy.deepcopy(collector_opts), reset_case), daemon=True)
        self._lock_session_for_write()
        self.busy = True
        self.error = ''
        try:
            self.worker.start()
        except BaseException:
            self.busy = False
            self._release_session_lock_if_idle()
            raise

    def _collect(self, opts, reset_case):
        try:
            sample = self.collector(**opts)
            with self.lock:
                previous = self.samples[-1] if self.samples else None
                if reset_case and self.reproduction:
                    self._append('archive_reproduction', dict(timestamp=now()))
                    self.reproduction_history.append(self.reproduction)
                    self.reproduction = None
                    self._invalidate_share_reviews(self.session_id)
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
            self.deadline = replay.elapsed_clock() + duration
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
        next_run = replay.elapsed_clock()
        try:
            while not event.is_set() and replay.elapsed_clock() < self.deadline:
                with self.lock:
                    if not event.is_set() and not self.busy and next_run <= replay.elapsed_clock() < self.deadline:
                        self._launch(opts)
                        next_run = replay.elapsed_clock() + self.interval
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
            if not self.monitoring or self.stop_event.is_set() or replay.elapsed_clock() >= self.deadline:
                raise ValueError('请先开始持续观察。')
            if self.busy:
                raise ValueError('当前正在采集，请等待完成后再补采。')
            self._launch(self._monitor_options)

    def history(self, session=None):
        with self.lock:
            if session is None or session == self.session_id:
                return present_history(dict(session_id=self.session_id, samples=self.samples, events=self.events,
                                            manual_proxy=self.manual_proxy, reproduction=self.reproduction,
                                            reproduction_history=self.reproduction_history, _deadline=self._replay_deadline))
            return self._read_history(session)

    def _read_history(self, session):
        path = self._path(session)
        result = dict(session_id=session, samples=[], events=[], warnings=[], manual_proxy={}, reproduction=None, reproduction_history=[])
        with path.open(encoding='utf-8') as f:
            for line in f:
                try:
                    row = json.loads(line)
                    if row['kind'] == 'sample':
                        result['samples'].append(row['data'])
                    elif row['kind'] == 'event':
                        result['events'].append(row['data'])
                    elif row['kind'] == 'archive_reproduction':
                        if result['reproduction']:
                            result['reproduction_history'].append(result['reproduction'])
                            result['reproduction'] = None
                    elif row['kind'] == 'reproduction':
                        case = row['data']
                        case.pop('timestamp', None)
                        previous = result['reproduction']
                        if previous:
                            if previous['started'] == case['started']:
                                case['attempts'] = previous['attempts'][:-1] + case['attempts']
                            elif all(previous[k] == case[k] for k in replay.IDENTITY):
                                case['attempts'] = previous['attempts'] + case['attempts']
                            else:
                                result['reproduction_history'].append(previous)
                        result['reproduction'] = case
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
            issues = [i for i in presented.get('assessment', {}).get('issues', [])
                      if i.get('level') in ('warn', 'error') and summary['level'] in ('warn', 'error')]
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
        # 并发轮询共用一次检测，读取系统命令时仍能开始、停止或保存采样。
        with self._proxy_lock:
            if self._proxy_cache is None or time.monotonic() >= self._proxy_cache_until:
                self._proxy_cache = detect_local_proxies()
                self._proxy_cache_until = time.monotonic() + 4
            detected = copy.deepcopy(self._proxy_cache)
        with self.lock:
            session = assess_session(self.samples, self.events)
            return dict(busy=self.busy, monitoring=self.monitoring, interval=self.interval,
                duration=self.duration, remaining=max(0, int(self.deadline-replay.elapsed_clock())) if self.monitoring else 0,
                error=self.error, samples=_present_samples(self.samples[-300:], session), events=copy.deepcopy(self.events[-1000:]),
                session_assessment=session, detected_proxies=detected,
                reproduction=replay.present(self.reproduction, self._replay_deadline),
                reproduction_history=[replay.present(c) for c in self.reproduction_history[-10:]],
                sessions=copy.deepcopy(self._sessions()), session_id=self.session_id, data_dir=str(self.directory),
                manual_proxy=copy.deepcopy(self.manual_proxy), prefs=copy.deepcopy(self.prefs))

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
        if fmt == 'ai' or options:
            raise ValueError('请先生成分享预览，核对后确认保存。')
        # CLI / older integrations receive the minimum-data, redacted default profile.
        return export_report(self.history(session_id), self.directory / 'exports', fmt)

    def close(self):
        self.stop()
        with self.lock:
            if self.reproduction and self.reproduction['status'] == 'running':
                # 已到期时由采样线程保存超时结果，退出仍需等待在途请求结束。
                if replay.elapsed_clock() < self._replay_deadline:
                    self._finish_running(dict(outcome='cancelled', error=''))
                else:
                    self._feedback.set()
        worker = self.worker
        if worker and worker.is_alive():
            worker.join(timeout=replay.FINISH_GRACE)
