import argparse
import json
import os
import signal
import sys
import threading
from pathlib import Path
from .manager import Manager


def main():
    parser = argparse.ArgumentParser(description='Network Lens 网络观察 · 无需 AI 的 macOS 本地诊断')
    parser.add_argument('mode', nargs='?', default='gui', choices=['gui','serve','tui','collect','export'])
    parser.add_argument('--data-dir', help='记录存储目录；默认用户 Library/Application Support/NetworkLens')
    parser.add_argument('--target', action='append', help='无凭据与查询参数的 HTTP/HTTPS 网址，最多三个')
    parser.add_argument('--proxy', default='', help='选填本机 HTTP/SOCKS5 代理，例如 http://127.0.0.1:7890')
    parser.add_argument('--logs', action='store_true', help='读取最近 5 分钟系统网络日志（可能受权限限制）')
    parser.add_argument('--session', help='导出历史记录编号')
    parser.add_argument('--format', default='zip', choices=['zip','md','html'],
                        help='命令行导出格式，默认 zip。导出 AI 对话 Markdown 请在图形界面或终端界面的“搜索与求助”中预览并确认。')
    args = parser.parse_args()
    os.umask(0o077)
    manager = Manager(args.data_dir)
    try:
        if args.mode == 'tui':
            from .tui import run
            run(manager)
        elif args.mode == 'collect':
            manager.collect(dict(targets=args.target,extra_proxy=args.proxy,include_logs=args.logs))
            manager.worker.join(timeout=30)
            state = manager.state()
            if state['busy'] or state['error'] or not state['samples']:
                print(state['error'] or '采集超时', file=sys.stderr)
                return 1
            print(json.dumps(state['samples'][-1]['summary'], ensure_ascii=False))
            print(manager.export(fmt=args.format))
        elif args.mode == 'export':
            print(manager.export(args.session, args.format))
        else:
            from .server import make_server
            server = make_server(manager)
            def stop(*_):
                threading.Thread(target=server.shutdown, daemon=True).start()
            signal.signal(signal.SIGTERM, stop)
            signal.signal(signal.SIGINT, stop)
            print(server.url, flush=True)
            if args.mode == 'gui':
                import webbrowser
                webbrowser.open(server.url)
            try:
                server.serve_forever(poll_interval=.25)
            finally:
                server.server_close()
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        print(f'启动或操作失败：{exc}\n已完成的记录保留在：{manager.directory}', file=sys.stderr)
        return 1
    finally:
        manager.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
