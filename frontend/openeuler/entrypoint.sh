#!/bin/sh
set -eu
: "${SOC_AUTH_VERIFY_URL:?Set HTTPS verification URL}"
: "${SOC_AUTH_SERVER_NAME:?Set verification server name}"
# 拒绝配置指令、变量和空白符注入。保留模板内 Nginx 原生变量。
case "$SOC_AUTH_VERIFY_URL" in *[!a-zA-Z0-9._:/%~?=\&,+-]*) exit 64 ;; esac
case "$SOC_AUTH_SERVER_NAME" in *[!a-zA-Z0-9._-]*) exit 64 ;; esac
printf '%s\n' "$SOC_AUTH_VERIFY_URL" | grep -Eq '^https://[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?(/.*)?$'
envsubst '${SOC_AUTH_VERIFY_URL} ${SOC_AUTH_SERVER_NAME}' \
    < /etc/nginx/templates/default.conf.template > /etc/nginx/conf.d/default.conf
nginx -t
exec "$@"
