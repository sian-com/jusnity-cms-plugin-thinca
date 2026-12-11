#!/bin/sh
# 公開ページのボリュームが空のとき（初回起動）だけ、イメージ内の初期ページを写す。
set -eu
DEST=/usr/share/nginx/html
if [ ! -f "$DEST/index.html" ]; then
  cp -a /opt/site_seed/. "$DEST/"
  echo "lab-seed: copied initial site pages into $DEST"
fi
