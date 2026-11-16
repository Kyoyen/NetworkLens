#!/bin/zsh
export LC_CTYPE=en_US.UTF-8
for lens_app in "${0:A:h}/网络观察.app" "$HOME/Applications/网络观察.app" /Applications/网络观察.app; do
  lens_backend="$lens_app/Contents/Resources/backend/netlens-backend"
  if [[ -x "$lens_backend" ]]; then
    exec "$lens_backend" tui "$@"
  fi
done
echo '没有找到网络观察.app。请将本文件与 App 放在同一文件夹，或先将 App 放入“应用程序”。'
echo '按回车关闭。'
read
