#!/bin/sh
set -eu
if [ "$1" != postgres ]; then exec "$@"; fi
umask 077
: "${POSTGRES_USER:=postgres}" "${POSTGRES_DB:=$POSTGRES_USER}"
dir=/var/lib/postgresql/data
test "$PGDATA" = "$dir/cluster"
if [ ! -s "$PGDATA/PG_VERSION" ]; then
    # 绝不在旧容器的卷上另建空库。失败时保留未完成目录供管理员检查。
    if [ -n "$(ls -A "$dir")" ]; then
        echo 'Unrecognized or incomplete data volume. Inspect before restoring.' >&2
        exit 1
    fi
    : "${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD}"
    stage="$dir/initializing"
    initdb -D "$stage" -U postgres --locale=C --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256 --data-checksums
    echo 'host all all all scram-sha-256' >> "$stage/pg_hba.conf"
    # 初始配置期间只开放本地 Unix 套接字。业务账号不具备数据库超级权限。
    pg_ctl -D "$stage" -o "-c listen_addresses='' -k /tmp" -w start
    trap 'pg_ctl -D "$stage" -m immediate -w stop >/dev/null' EXIT
    export POSTGRES_USER POSTGRES_DB POSTGRES_PASSWORD
    psql -X -h /tmp -U postgres -d postgres -v ON_ERROR_STOP=1 <<'SQL'
\getenv login POSTGRES_USER
\getenv db POSTGRES_DB
\getenv passwd POSTGRES_PASSWORD
SELECT format('CREATE ROLE %I LOGIN', :'login') WHERE :'login' <> 'postgres' \gexec
ALTER ROLE :"login" PASSWORD :'passwd';
SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'login') WHERE :'db' <> 'postgres' \gexec
SQL
    if [ -f /docker-entrypoint-initdb.d/01-vector.sql ]; then
        psql -X -h /tmp -U postgres -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/01-vector.sql
    fi
    pg_ctl -D "$stage" -m fast -w stop
    trap - EXIT
    mv "$stage" "$PGDATA"
fi
test "$(cat "$PGDATA/PG_VERSION")" = 16
unset POSTGRES_PASSWORD
exec "$@" -D "$PGDATA" -k /tmp -c listen_addresses='*'
