"""只创建本机一次性数据库。运行方式见 docs/CORE_ENDURANCE.md。"""

import argparse
import asyncio
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def require(ok: object, detail: str) -> None:
    if not ok:
        raise RuntimeError(detail)


def docker(*args: str, timeout: int = 60) -> str:
    try:
        result = subprocess.run(
            ["docker", *args], capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Docker {args[0]} 超时") from None
    # 命令行中可能有临时连接参数，不把参数、环境或错误原文写入测试报告。
    require(result.returncode == 0, f"Docker {args[0]} 失败")
    return result.stdout.strip()


def ready(pg: str) -> None:
    for _ in range(120):
        if (
            subprocess.run(
                ["docker", "exec", pg, "pg_isready", "-U", "postgres", "-h", "127.0.0.1"],
                capture_output=True,
                timeout=5,
            ).returncode
            == 0
        ):
            return
        time.sleep(0.25)
    raise RuntimeError("一次性数据库未就绪")


def provision(stack: ExitStack) -> tuple[str, str]:
    endpoint = docker("context", "inspect", "-f", "{{.Endpoints.docker.Host}}")
    require(endpoint.startswith("unix://"), "只允许本地 Docker")
    os.environ["DOCKER_HOST"] = endpoint
    label = f"shadowtrace.soak={secrets.token_hex(12)}"

    def create(*args: str) -> str:
        instance = docker("run", "--pull=never", "-d", "--rm", "--label", label, *args)
        require(re.fullmatch("[a-f0-9]{64}", instance), "测试容器 ID 无效")
        stack.callback(docker, "stop", "-t", "5", instance)
        return instance

    # 命名空间持有者使 PG 重启后地址不变。宿主端口随机分配，PG 用匿名卷。
    secret = secrets.token_hex(32)
    owner = create(
        "-p",
        "127.0.0.1::5432",
        "-p",
        "127.0.0.1::6379",
        "redis:7",
        "redis-server",
        "--requirepass",
        secret,
        "--save",
        "",
    )
    pg = create(
        "--network",
        f"container:{owner}",
        "-e",
        f"POSTGRES_PASSWORD={secret}",
        "-e",
        "POSTGRES_DB=core_test",
        "pgvector/pgvector:pg16",
        "-c",
        "track_commit_timestamp=on",
    )
    ready(pg)
    addr, redis = (docker("port", owner, f"{port}/tcp") for port in (5432, 6379))
    for address in (addr, redis):
        require(re.fullmatch(r"127\.0\.0\.1:[0-9]{4,5}", address), "测试端口未绑定回环")
        require(int(address.split(":")[1]) not in (5432, 6379), "测试端口无效")
    sql = ("exec", pg, "psql", "-XAt", "-U", "postgres", "-d", "core_test", "-c")
    require(
        docker(
            *sql,
            "SELECT current_database()||':'||count(*) FROM pg_tables WHERE schemaname='public'",
        )
        == "core_test:0",
        "测试库必须全新且为空",
    )
    docker(*sql, "CREATE EXTENSION vector")
    url = f"postgresql://postgres:{secret}@{addr}/core_test"
    cache = f"redis://:{secret}@{redis}"
    os.environ.update(
        DATABASE_URL=url.replace("postgresql:", "postgresql+asyncpg:"),
        REDIS_URL=f"{cache}/0",
        CELERY_BROKER_URL=f"{cache}/1",
        CELERY_RESULT_BACKEND=f"{cache}/2",
        SOURCE_MODE="trusted_audit",
        DISPOSITION_MODE="disabled",
        DISPOSITION_ADAPTER_KIND="disabled",
        SIMULATION_ENABLED="false",
    )
    subprocess.run(
        [sys.executable, "-B", "-m", "app.db.release_migration", "--upgrade"], check=True
    )
    return pg, url


def candidate() -> dict[str, str]:
    # 开始和结束双向检查，避免跨版本复用长测结果。
    base = ROOT.parent
    digest = subprocess.check_output(
        [sys.executable, "-B", "scripts/release_baseline.py", "--verify-head"],
        cwd=base,
        text=True,
    ).strip()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=base, text=True).strip()
    return {"commit": commit, "baseline": digest}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["smoke", "soak24"], required=True)
    args = parser.parse_args()
    require(sys.flags.isolated, "请以 python -I 运行")
    os.chdir(ROOT)
    for base in (ROOT, ROOT.parent):
        require(not (base / ".env").exists(), "请使用不含站点配置的独立检出")
    keep = {"HOME", "LANG", "PATH", "TMPDIR", "LC_ALL"}
    for key in list(os.environ):
        if key not in keep:
            del os.environ[key]
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.path[:0] = [str(ROOT), str(ROOT.parent)]

    def stop(*_: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    proof = candidate()
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="core-endurance-"))
        pg, url = provision(stack)
        from tests.soak.workload import exercise

        def restart() -> None:
            docker("restart", "-t", "5", pg)
            ready(pg)

        result = asyncio.run(exercise(args.profile, Path(folder), url, restart))
    require(candidate() == proof, "验收过程中发行基线发生变化")
    result.update(proof)
    # 回收失败不得打印通过标记。
    print("SOC_ENDURANCE_PASS", json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
