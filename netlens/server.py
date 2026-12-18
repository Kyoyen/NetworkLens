import hmac
import json
import secrets
import threading
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, quote

WEB = Path(__file__).parent / 'web'


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def make_server(manager, port=0):
    token = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *args):
            pass  # URLs / tokens never go to access logs.

        def send(self, status, data, content='application/json; charset=utf-8', filename=None):
            if isinstance(data, (dict, list)):
                data = json.dumps(data, ensure_ascii=False).encode()
            elif isinstance(data, str):
                data = data.encode()
            self.send_response(status)
            self.send_header('Content-Type', content)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
            if filename:
                disposition = (f'attachment; filename="{filename}"' if filename.isascii() else
                               f"attachment; filename*=UTF-8''{quote(filename)}")
                self.send_header('Content-Disposition', disposition)
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def authorized(self):
            expected = f'127.0.0.1:{self.server.server_port}'
            if self.headers.get('Host') != expected:
                self.send(403, {'error':'拒绝非本机来源'})
                return False
            origin = self.headers.get('Origin')
            if origin and origin != 'http://' + expected:
                self.send(403, {'error':'拒绝跨站请求'})
                return False
            given = self.headers.get('X-Netlens-Token', '')
            if not hmac.compare_digest(given, token):
                self.send(401, {'error':'本地会话已失效，请重新打开应用'})
                return False
            return True

        def do_GET(self):
            url = urlsplit(self.path)
            if url.path in ('/', '/app.js', '/style.css'):
                if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}':
                    return self.send(403, {'error':'拒绝非本机来源'})
                file = WEB / ('index.html' if url.path == '/' else url.path[1:])
                types = {'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'}
                try:
                    return self.send(200, file.read_bytes(), types[file.suffix])
                except OSError:
                    return self.send(500, {'error':'界面资源缺失，请从完整的应用包启动'})
            if not self.authorized():
                return
            try:
                query = parse_qs(url.query)
                if url.path == '/api/state':
                    return self.send(200, manager.state())
                if url.path == '/api/session':
                    return self.send(200, manager.history(query.get('id',[None])[0]))
                if url.path == '/api/export':
                    fmt = query.get('format',['zip'])[0]
                    path = manager.export(query.get('session',[None])[0], fmt,
                                          review_id=query.get('review',[None])[0],
                                          reviewed=query.get('reviewed',['0'])[0] == '1')
                    return self.send(200, path.read_bytes(), {'zip':'application/zip','md':'text/markdown; charset=utf-8','ai':'text/markdown; charset=utf-8','html':'text/html; charset=utf-8'}[fmt], path.name)
                return self.send(404, {'error':'页面不存在'})
            except (ValueError, FileNotFoundError) as exc:
                self.send(400, {'error':str(exc)})
            except Exception as exc:
                self.send(500, {'error':f'本地操作失败：{exc}'})

        def do_POST(self):
            if not self.authorized():
                self.close_connection = True
                return
            try:
                if self.headers.get('Content-Type','').split(';')[0] != 'application/json':
                    raise ValueError('请求需使用 JSON')
                size = int(self.headers.get('Content-Length','0'))
                if not 0 <= size <= 8192:
                    raise ValueError('请求过大')
                self.connection.settimeout(5)
                data = json.loads(self.rfile.read(size) or b'{}')
                if not isinstance(data, dict):
                    raise ValueError('无效参数')
                route = urlsplit(self.path).path
                if route == '/api/share-preview':
                    return self.send(200, manager.prepare_share(data.get('session'), data.get('options')))
                if route == '/api/collect':
                    save_prefs = data.pop('save_prefs', True)
                    manager.collect(data, save_prefs=save_prefs)
                elif route == '/api/reproduction/start':
                    manager.start_reproduction(data)
                elif route == '/api/reproduction/finish':
                    manager.finish_reproduction(data)
                elif route == '/api/start':
                    manager.start(data)
                elif route == '/api/stop':
                    manager.stop()
                elif route == '/api/manual-proxy':
                    manager.set_manual_proxy(data)
                elif route == '/api/prefs':
                    manager.set_prefs(data)
                elif route == '/api/sample-now':
                    manager.sample_now()
                elif route == '/api/delete-session':
                    manager.delete_session(data.get('session_id', data.get('session')))
                elif route == '/api/note':
                    manager.note(data.get('text',''))
                elif route == '/api/open-folder':
                    directory = manager.directory / 'exports'
                    directory.mkdir(exist_ok=True, mode=0o700)
                    subprocess.run(['/usr/bin/open',str(directory)], timeout=5, check=True)
                elif route == '/api/quit':
                    self.send(200, {'ok':True})
                    threading.Thread(target=self.server.shutdown, daemon=True).start()
                    return
                else:
                    return self.send(404, {'error':'操作不存在'})
                self.send(200, {'ok':True})
            except (ValueError, TypeError, FileNotFoundError) as exc:
                self.send(400, {'error':str(exc)})
            except Exception as exc:
                self.send(500, {'error':f'操作未完成：{exc}'})

    server = Server(('127.0.0.1', port), Handler)
    server.url = f'http://127.0.0.1:{server.server_port}/#{token}'
    return server
