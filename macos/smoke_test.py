#!/usr/bin/env python3
"""Exercise the bundled backend without a usable external Python environment.

Usage: python3 macos/smoke_test.py /path/to/网络观察.app
Uses temporary data, a local HTTP target, and a real 80x24 terminal. It never
modifies network settings or accesses the user's NetworkLens history.
"""
import argparse
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import tempfile
import termios
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def isolated_environment(work):
    env = {
        'PATH': '/usr/bin:/bin:/usr/sbin:/sbin',
        'HOME': str(work / 'home'),
        'TMPDIR': str(work),
        'PYTHONHOME': str(work / 'does-not-exist-python'),
        'PYTHONPATH': str(work / 'does-not-exist-modules'),
        'PYTHONNOUSERSITE': '1',
        'LANG': 'en_US.UTF-8',
        'LC_ALL': 'en_US.UTF-8',
        'TERM': 'xterm-256color',
    }
    Path(env['HOME']).mkdir()
    return env


def stop_process(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
    if process.stdout:
        process.stdout.close()


def read_until(fd, marker, process, timeout):
    data = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if select.select([fd], [], [], min(.2, max(0, deadline-time.monotonic())))[0]:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            data.extend(chunk)
            if marker in data:
                return bytes(data)
            check(len(data) < 1024 * 1024, 'Unexpectedly large startup output')
        if process.poll() is not None:
            break
    raise RuntimeError('Process did not become ready: ' + data.decode('utf-8', 'replace')[-2000:])


class LocalTarget(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'NetworkLens packaged application smoke test\n'
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_service(backend, work, env, timeout):
    target = ThreadingHTTPServer(('127.0.0.1', 0), LocalTarget)
    thread = threading.Thread(target=target.serve_forever, daemon=True)
    thread.start()
    process = None
    try:
        with (work / 'backend.stderr').open('wb') as error_log:
            process = subprocess.Popen(
                [str(backend), 'serve', '--data-dir', str(work / 'service-data')],
                cwd=work, env=env, stdout=subprocess.PIPE, stderr=error_log,
                start_new_session=True,
            )
            line = read_until(process.stdout.fileno(), b'\n', process, timeout).splitlines()[0].decode()
            url = urllib.parse.urlsplit(line)
            check(url.scheme == 'http' and url.hostname == '127.0.0.1' and bool(url.fragment), 'Invalid service URL')
            base = urllib.parse.urlunsplit((url.scheme, url.netloc, '', '', ''))
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

            def request(path, data=None, authenticated=True):
                headers = {'X-Netlens-Token': url.fragment} if authenticated else {}
                if data is not None:
                    headers['Content-Type'] = 'application/json'
                req = urllib.request.Request(base + path,
                    data=None if data is None else json.dumps(data).encode(), headers=headers)
                try:
                    with opener.open(req, timeout=5) as response:
                        return response.status, response.read()
                except urllib.error.HTTPError as response:
                    return response.code, response.read()

            for path, marker in [('/', b'overview-title'), ('/app.js', b'netlens'), ('/style.css', b'body')]:
                code, body = request(path, authenticated=False)
                check(code == 200 and marker in body, 'Missing packaged static asset: ' + path)
            check(request('/api/state', authenticated=False)[0] == 401, 'Unauthenticated API was accepted')
            target_url = f'http://127.0.0.1:{target.server_port}/'
            check(request('/api/collect', {'targets': [target_url], 'include_logs': False})[0] == 200, 'Collection request failed')
            deadline = time.monotonic() + timeout
            state = {}
            while time.monotonic() < deadline:
                code, body = request('/api/state')
                check(code == 200, 'Cannot read collection status')
                state = json.loads(body)
                check(not state.get('error'), state.get('error'))
                if not state['busy'] and state.get('samples'):
                    break
                time.sleep(.2)
            check(not state.get('busy') and len(state.get('samples', [])) == 1, 'Collection did not finish')
            sample = state['samples'][0]
            check(bool(sample.get('evidence')), 'System evidence was not collected')
            check(any(p.get('route') == 'no_explicit_proxy' and p.get('status') == 'ok'
                      and str(p.get('http_code')) == '200' for p in sample.get('probes', [])),
                  'Bundled collector did not complete the local HTTP request')
            code, archive = request('/api/export?format=zip')
            check(code == 200, 'Export failed')
            with zipfile.ZipFile(io.BytesIO(archive)) as z:
                check(z.namelist()[0] == '交给AI对话.md', 'First ZIP entry should be 交给AI对话.md')
                check(set(z.namelist()) == {'交给AI对话.md', '先读我.txt', '求助报告.md', 'report.html', 'evidence.json',
                    '搜索关键词.txt', '问题描述.txt', '交给Agent.md', '分享内容说明.json'}, 'Incomplete export archive')
                check(z.testzip() is None, 'Corrupt export archive')
                check(len(json.loads(z.read('evidence.json'))['samples']) == 1, 'Export lost the collected sample')
                check('网络' in z.read('report.html').decode(), 'Unreadable HTML report')
            check(request('/api/quit', {})[0] == 200, 'Quit request failed')
            check(process.wait(timeout=10) == 0, 'Backend did not exit cleanly')
            print('PASS: bundled service, 3 web assets, token protection, real collection and ZIP export')
    except Exception as exc:
        stderr = (work / 'backend.stderr').read_text(errors='replace') if (work / 'backend.stderr').exists() else ''
        raise RuntimeError(str(exc) + ('\nBackend stderr: ' + stderr[-2000:] if stderr else '')) from exc
    finally:
        if process:
            stop_process(process)
        target.shutdown()
        target.server_close()
        thread.join(timeout=2)


def test_tui(backend, work, env):
    master, slave = pty.openpty()
    process = None
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
        process = subprocess.Popen(
            [str(backend), 'tui', '--data-dir', str(work / 'tui-data')],
            cwd=work, env=env, stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True,
        )
        os.close(slave)
        slave = -1
        read_until(master, b'NETWORK LENS', process, 15)
        os.write(master, b'q')
        # Keep draining terminal output while waiting: a small PTY buffer can
        # otherwise block curses before it reaches the queued Q keystroke.
        deadline = time.monotonic() + 10
        while process.poll() is None and time.monotonic() < deadline:
            if select.select([master], [], [], .1)[0]:
                try:
                    os.read(master, 65536)
                except OSError:
                    break
        check(process.wait(timeout=1) == 0, 'TUI did not exit cleanly')
        print('PASS: bundled curses TUI rendered in 80x24 PTY and exited with Q')
    finally:
        if process:
            stop_process(process)
        os.close(master)
        if slave >= 0:
            os.close(slave)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app', type=Path)
    parser.add_argument('--timeout', type=int, default=60, choices=range(1, 121), metavar='SECONDS')
    args = parser.parse_args()
    backend = args.app.resolve() / 'Contents/Resources/backend/netlens-backend'
    check(backend.is_file() and os.access(backend, os.X_OK), 'Bundled executable not found: ' + str(backend))
    with tempfile.TemporaryDirectory(prefix='networklens-package-smoke-') as directory:
        work = Path(directory)
        env = isolated_environment(work)
        test_service(backend, work, env, args.timeout)
        test_tui(backend, work, env)
    print('PASS: no external Python path or source directory required; temporary test data removed')


if __name__ == '__main__':
    main()
