"""按用户反馈划分复现阶段。历史只保存实测数据，读取时重新诊断。"""
import copy
import math
import re
import time
from datetime import datetime
from urllib.parse import urlsplit

from .collector import validate_target
from .report import reject_credentials

WINDOW = 60
FINISH_GRACE = 25
INTERVAL = 12
IDENTITY = ('app', 'operation', 'target')


def elapsed_clock():
    """Darwin 的 CLOCK_MONOTONIC 包含整机睡眠，Python monotonic 使用的 mach_absolute_time 不包含。"""
    return time.clock_gettime(getattr(time, 'CLOCK_BOOTTIME', time.CLOCK_MONOTONIC))


def timestamp():
    return datetime.now().astimezone().isoformat(timespec='microseconds')


def validate(data, *, feedback=False):
    limits = {'outcome': 20, 'error': 500} if feedback else {
        'app': 100, 'operation': 200, 'symptom': 500, 'target': 512, 'change': 500}
    if not isinstance(data, dict) or data.keys() - limits.keys():
        raise ValueError('复现信息包含无效字段。')
    values = {}
    for key, limit in limits.items():
        text = data.get(key, '')
        if not isinstance(text, str) or len(text) > limit or any(ord(c) < 32 or ord(c) == 127 for c in text):
            raise ValueError(f'{key} 需为不超过 {limit} 字的单行文字。')
        reject_credentials(text)
        if re.search(r'(?:密码|密钥|令牌|口令|验证码|订阅链接|token|cookie|secret|password)\s*[:：=]', text, re.I):
            raise ValueError('请移除凭据、密钥或订阅链接。')
        values[key] = text.strip()
    if feedback:
        if values['outcome'] not in ('success', 'failure', 'cancelled', 'occasional'):
            raise ValueError('请选择本次操作的结果。')
    else:
        if not values['app'] or not values['operation']:
            raise ValueError('请填写应用名称和要复现的操作。')
        if values['target']:
            values['target'] = validate_target(values['target'])
            # curl URL 展开可能把一个路径变成多次请求。
            if re.search(r'[{}\[\]]', urlsplit(values['target']).path):
                raise ValueError('服务地址只允许单个路径，请移除花括号和方括号。')
    return values


def reference_sites(sample, target):
    """只复用最近一轮检查中实际探测过的不同主机。"""
    hosts = {urlsplit(target).hostname.rstrip('.')} if target else set()
    sites = []
    for probe in sample.get('probes', []):
        try:
            url = validate_target(probe.get('target'))
            reject_credentials(url)
        except ValueError:
            continue
        host = urlsplit(url).hostname.rstrip('.')
        if host in hosts or re.search(r'[{}\[\]]', urlsplit(url).path):
            continue
        sites.append(url)
        hosts.add(host)
        if len(hosts) == 2:
            break
    return sites


def new_case(previous, values):
    context = {k: values.get(k, '') for k in (*IDENTITY, 'symptom')}
    started = timestamp()
    attempt = dict(**context, started=started, ended='', outcome='pending', error='',
                   change=values.get('change', ''), samples=[])
    attempts = []
    if previous and all(previous[k] == context[k] for k in IDENTITY):
        attempts = previous['attempts']
    return dict(**context, started=started, status='running', attempts=[*attempts, attempt])


def present(case, deadline=None):
    if not case:
        return None
    from .diagnosis import assess_reproduction
    result = copy.deepcopy(case)
    remaining = 0
    if result['status'] in ('running', 'finishing'):
        if deadline is None:
            # 另一进程仍可能持锁工作。过期的未完成记录不算一次失败。
            remaining = WINDOW - (time.time() - datetime.fromisoformat(result['started']).timestamp())
        else:
            remaining = deadline - elapsed_clock()
        if remaining <= 0 and result['status'] == 'running':
            result['status'] = 'timeout'
            result['attempts'][-1]['outcome'] = 'timeout'
        elif deadline is None and result['status'] == 'finishing' and remaining <= -FINISH_GRACE:
            # 已收到反馈，进程中断后不能将其改判为超时未反馈。
            result['status'] = 'completed'
    result['remaining_seconds'] = max(0, math.ceil(remaining)) if result['status'] == 'running' else 0
    result['assessment'] = assess_reproduction(result)
    return result
