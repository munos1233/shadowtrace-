#!/bin/sh
set -eu
if [ "$1" != redis-server ]; then exec "$@"; fi
shift
: "${REDISCLI_AUTH:?Set a dedicated Redis password}"
case "$REDISCLI_AUTH" in *[!a-zA-Z0-9_-]*) exit 64 ;; esac
test "${#REDISCLI_AUTH}" -ge 32 || exit 64
# 只通过标准输入提供口令，命令行与持久卷不携带明文配置。
exec redis-server - "$@" <<EOF
bind 0.0.0.0
protected-mode yes
requirepass $REDISCLI_AUTH
dir /data
EOF
