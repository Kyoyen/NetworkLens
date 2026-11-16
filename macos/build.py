import os, plistlib, shutil, subprocess, sys, tempfile
from pathlib import Path
root = Path(__file__).resolve().parents[1]
# Build outside File Provider folders: cloud metadata can invalidate code signing.
app = Path.home() / 'Library/Caches/NetworkLensBuild/网络观察.app'
contents = app / 'Contents'
resources = contents / 'Resources'
(resources).mkdir(parents=True, exist_ok=True)
(contents / 'MacOS').mkdir(exist_ok=True)
shutil.copytree(root/'netlens', resources/'netlens', dirs_exist_ok=True, ignore=shutil.ignore_patterns('__pycache__'))
for generated_cache in (resources/'netlens').rglob('__pycache__'):
    shutil.rmtree(generated_cache)
shutil.copyfile(root/'macos/NetworkLens.icns', resources/'NetworkLens.icns')
(resources/'python-path.txt').write_text(sys.executable)
(resources/'launch.py').write_text("import sys\nfrom pathlib import Path\nsys.path.insert(0,str(Path(__file__).resolve().parent))\nfrom netlens.__main__ import main\nsys.argv=[sys.argv[0], 'serve']\nraise SystemExit(main())\n")
with (contents/'Info.plist').open('wb') as f:
    plistlib.dump({'CFBundleExecutable':'NetworkLens','CFBundleIconFile':'NetworkLens.icns','CFBundleIdentifier':'local.networklens.app','CFBundleName':'网络观察','CFBundleDisplayName':'网络观察','CFBundlePackageType':'APPL','CFBundleShortVersionString':'0.1.0','NSHighResolutionCapable':True,'LSMinimumSystemVersion':'12.0','NSAppTransportSecurity':{'NSAllowsLocalNetworking':True}},f)
with tempfile.TemporaryDirectory(prefix='networklens-build-') as stage:
    source = Path(stage)/'Launcher.swift'
    source.write_bytes((root/'macos/Launcher.swift').read_bytes())
    binary = Path(stage)/'NetworkLens'
    subprocess.run(['/usr/bin/swiftc',str(source),'-o',str(binary),'-framework','Cocoa','-framework','WebKit'],check=True,timeout=300)
    shutil.copyfile(binary, contents/'MacOS/NetworkLens')
    (contents/'MacOS/NetworkLens').chmod(0o755)
subprocess.run(['/usr/bin/xattr', '-cr', str(app)], check=True, timeout=30)
subprocess.run(['/usr/bin/codesign','--force','--deep','--sign','-',str(app)],check=True,timeout=30)
print(app)
