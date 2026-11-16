"""Build a self-contained universal macOS app and downloadable archives."""
import argparse
import hashlib
import importlib.metadata
import plistlib
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netlens import __version__


def run(args, timeout=300, **kwargs):
    subprocess.run([str(a) for a in args], check=True, timeout=timeout, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=['universal2', 'arm64', 'x86_64'], default='universal2')
    parser.add_argument('--output', type=Path, default=Path.home() / 'Library/Caches/NetworkLensBuild')
    parser.add_argument('--app-only', action='store_true', help='Skip DMG and ZIP creation')
    args = parser.parse_args()
    if sys.platform != 'darwin':
        parser.error('App packaging requires macOS and Xcode Command Line Tools.')
    try:
        importlib.metadata.version('pyinstaller')
    except importlib.metadata.PackageNotFoundError:
        parser.error('Build dependency missing: python3 -m pip install -r macos/requirements-build.txt')
    args.output.mkdir(parents=True, exist_ok=True)
    app_output = args.output / ('NetworkLens-' + __version__ + '-' + args.arch + '.app')
    if app_output.exists():
        parser.error('Output already exists; choose another --output directory: ' + str(app_output))
    # Stage outside synced folders; no installed app or user data is modified.
    with tempfile.TemporaryDirectory(prefix='networklens-package-') as temp:
        stage = Path(temp)
        payload = stage / '网络观察'
        app = payload / '网络观察.app'
        contents = app / 'Contents'
        resources = contents / 'Resources'
        (contents / 'MacOS').mkdir(parents=True)
        resources.mkdir()
        run([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean', '--onedir',
             '--name', 'netlens-backend', '--target-arch', args.arch,
             '--paths', ROOT, '--add-data', str(ROOT / 'netlens/web') + ':netlens/web',
             '--distpath', stage / 'frozen', '--workpath', stage / 'work',
             '--specpath', stage, ROOT / 'macos/backend.py'], cwd=stage)
        # PyInstaller signs its native binaries; Resources also seals the mixed data tree.
        # Helpers treats dotted data folders (python3.13) as malformed code bundles.
        shutil.copytree(stage / 'frozen/netlens-backend', resources / 'backend', symlinks=True)
        source = stage / 'Launcher.swift'
        source.write_bytes((ROOT / 'macos/Launcher.swift').read_bytes())
        archs = ['arm64', 'x86_64'] if args.arch == 'universal2' else [args.arch]
        binaries = []
        for arch in archs:
            binary = stage / ('NetworkLens-' + arch)
            run(['/usr/bin/swiftc', source, '-target', arch + '-apple-macosx14.0',
                 '-O', '-o', binary, '-framework', 'Cocoa', '-framework', 'WebKit'])
            binaries.append(binary)
        run(['/usr/bin/lipo', '-create', *binaries, '-output', contents / 'MacOS/NetworkLens'])
        shutil.copyfile(ROOT / 'macos/NetworkLens.icns', resources / 'NetworkLens.icns')
        shutil.copyfile(ROOT / 'macos/使用说明.txt', resources / '使用说明.txt')
        terminal = resources / '网络观察-终端.command'
        terminal.write_text('#!/bin/zsh\nexport LC_CTYPE=en_US.UTF-8\nexec "${0:A:h}/backend/netlens-backend" tui "$@"\n')
        terminal.chmod(0o755)
        licenses = resources / 'Licenses'
        licenses.mkdir()
        shutil.copytree(ROOT / 'macos/licenses', licenses, dirs_exist_ok=True)
        shutil.copyfile(Path(sysconfig.get_path('stdlib')) / 'LICENSE.txt', licenses / 'Python.txt')
        distribution = importlib.metadata.distribution('pyinstaller')
        license_file = next(f for f in distribution.files if str(f).endswith('licenses/COPYING.txt'))
        shutil.copyfile(distribution.locate_file(license_file), licenses / 'PyInstaller.txt')
        with (contents / 'Info.plist').open('wb') as f:
            plistlib.dump(dict(CFBundleExecutable='NetworkLens', CFBundleIconFile='NetworkLens.icns',
                CFBundleIdentifier='local.networklens.app', CFBundleName='网络观察',
                CFBundleDisplayName='网络观察', CFBundlePackageType='APPL',
                CFBundleShortVersionString=__version__, CFBundleVersion=__version__,
                NSHighResolutionCapable=True, LSMinimumSystemVersion='14.0',
                NSAppTransportSecurity={'NSAllowsLocalNetworking': True}), f)
        # Ad-hoc signing verifies integrity; this is not Developer ID notarization.
        run(['/usr/bin/codesign', '--force', '--deep', '--sign', '-', app], timeout=120)
        run(['/usr/bin/codesign', '--verify', '--deep', '--strict', app], timeout=60)
        shutil.copytree(app, app_output, symlinks=True)
        print('APP:', app_output, flush=True)
        if args.app_only:
            return
        shutil.copyfile(ROOT / 'macos/使用说明.txt', payload / '先读我.txt')
        shutil.copyfile(ROOT / 'macos/release-terminal.command', payload / '网络观察-终端.command')
        (payload / '网络观察-终端.command').chmod(0o755)
        (payload / 'Applications').symlink_to('/Applications')
        stem = 'NetworkLens-' + __version__ + '-macOS-' + args.arch
        archive = args.output / (stem + '.zip')
        dmg = args.output / (stem + '.dmg')
        run(['/usr/bin/ditto', '-c', '-k', '--sequesterRsrc', '--keepParent', payload, archive])
        run(['/usr/bin/hdiutil', 'create', '-volname', '网络观察 ' + __version__,
             '-srcfolder', payload, '-format', 'UDZO', '-ov', dmg])
        sums = args.output / 'SHA256SUMS.txt'
        sums.write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name + '\n' for p in [dmg, archive]))
        print('RELEASE:', dmg, archive, sums, sep='\n', flush=True)


if __name__ == '__main__':
    main()
