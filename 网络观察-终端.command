#!/bin/zsh
cd -- "${0:A:h}"
export LC_CTYPE=en_US.UTF-8
for lens_python in "${commands[python3]}" /opt/homebrew/bin/python3 /usr/local/bin/python3 /Library/Frameworks/Python.framework/Versions/3.13/bin/python3 /usr/bin/python3; do
  if [[ -x "$lens_python" ]] && "$lens_python" -c 'import sys; raise SystemExit(sys.version_info < (3, 10))' 2>/dev/null; then
    "$lens_python" -m netlens tui
    lens_result=$?
    if [[ $lens_result -ne 0 ]]; then
      echo '终端版未能启动。请保留上方报错；按回车关闭。'
      read
    fi
    exit $lens_result
  fi
done
echo '未找到 Python 3。需要 Python 3.10 或以上。按回车关闭。'
read
