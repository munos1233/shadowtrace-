"""真实 OpenSSL 探针装饰器与 SOC 监听的传输回归。"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import time
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from app.adapters.ohos_probe.command import command_mac, device_mac, message_mac
from app.adapters.ohos_probe.server import OhosProbeSessionManager, OhosProbeTCPServer, ProbeTlsConfig

DEVICE = "probe-p0-2-fixture"
TOKEN = "p02-loopback-fixture-token"
SECRET = "p02-loopback-fixture-device-secret"
MARKER = b"P02_WIRE_MUST_NOT_CONTAIN_THIS_MARKER"


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("probe-tls-fixtures")
    openssl = os.environ.get("EDR_OPENSSL_CLI") or shutil.which("openssl")
    if not openssl:
        pytest.skip("OpenSSL CLI is required for ephemeral TLS fixtures")

    def run(*arguments: str) -> None:
        subprocess.run([openssl, *arguments], cwd=root, check=True, capture_output=True, timeout=15)

    for ca in ("root", "other"):
        run("req", "-x509", "-sha256", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-pkeyopt", "ec_param_enc:named_curve", "-nodes",
            "-subj", f"/CN=Probe TLS fixture {ca}", "-days", "2", "-out", f"{ca}.pem",
            "-keyout", f"{ca}.key", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")

    for number, (name, ca, usage) in enumerate((
        ("server", "root", "serverAuth"),
        ("client", "root", "clientAuth"),
        ("wrong-client", "other", "clientAuth"),
        ("expired", "root", "serverAuth"),
    ), start=1):
        run("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-pkeyopt", "ec_param_enc:named_curve", "-nodes",
            "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
        extensions = (
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            f"extendedKeyUsage={usage}\nsubjectAltName=DNS:soc.fixture.test,IP:127.0.0.1\n"
        )
        if name == "expired":
            (root / "index.txt").touch()
            (root / "serial").write_text("10\n")
            (root / "expired.conf").write_text(
                "[ca]\ndefault_ca=test_ca\n[test_ca]\ndatabase=index.txt\nserial=serial\n"
                "private_key=root.key\ncertificate=root.pem\nnew_certs_dir=.\n"
                "default_md=sha256\npolicy=test_policy\nx509_extensions=test_extensions\n"
                "[test_policy]\ncommonName=supplied\n[test_extensions]\n" + extensions
            )
            run("ca", "-batch", "-notext", "-config", "expired.conf", "-in", "expired.csr",
                "-out", "expired.pem", "-startdate", "20200101000000Z", "-enddate", "20200102000000Z")
        else:
            (root / "certificate.ext").write_text(extensions)
            run("x509", "-req", "-sha256", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key",
                "-set_serial", str(number), "-days", "2", "-extfile", "certificate.ext", "-out", f"{name}.pem")
    return root


@pytest.fixture
def tls_client_binary() -> str:
    binary = os.environ.get("EDR_P0_2_CLIENT")
    if not binary:
        pytest.skip("run tools/test_p0_2_tls.sh to build the C++ TLS client")
    return binary


@pytest.fixture(autouse=True)
def authentication(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OHOS_PROBE_TOKEN", TOKEN)
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({DEVICE: SECRET}))
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_STATE_PATH", raising=False)


def provision(target: Path, fixtures: Path, *, ca: str = "root", client: str | None = None) -> Path:
    target.mkdir(mode=0o700)
    shutil.copyfile(fixtures / f"{ca}.pem", target / "ca.pem")
    if client:
        shutil.copyfile(fixtures / f"{client}.pem", target / "client.pem")
        shutil.copyfile(fixtures / f"{client}.key", target / "client.key")
        (target / "client.key").chmod(0o600)
    return target


def config(fixtures: Path, mode: str, certificate: str = "server") -> ProbeTlsConfig:
    return ProbeTlsConfig(mode, str(fixtures / f"{certificate}.pem"),
                          str(fixtures / f"{certificate}.key"), str(fixtures / "root.pem") if mode == "mtls" else "")


@asynccontextmanager
async def listen(tls: ProbeTlsConfig):
    manager = OhosProbeSessionManager()
    server = OhosProbeTCPServer(port=0, session_manager=manager, tls_config=tls)
    await server.start()
    assert server.is_running, server.bind_error
    try:
        yield server
    finally:
        await server.stop()


@asynccontextmanager
async def recording_relay(destination: int):
    capture = bytearray()
    active: set[asyncio.Task] = set()

    async def copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        while block := await reader.read(4096):
            if len(capture) < 512 * 1024:
                capture.extend(block[:512 * 1024 - len(capture)])
            writer.write(block)
            await writer.drain()

    async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        active.add(task)
        try:
            remote_reader, remote_writer = await asyncio.open_connection("127.0.0.1", destination)
            pumps = [asyncio.create_task(copy(reader, remote_writer)), asyncio.create_task(copy(remote_reader, writer))]
            try:
                await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for pump in pumps:
                    pump.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
                remote_writer.close()
                await remote_writer.wait_closed()
        finally:
            writer.close()
            await writer.wait_closed()
            active.discard(task)

    server = await asyncio.start_server(relay, host="127.0.0.1", port=0)
    try:
        yield server.sockets[0].getsockname()[1], capture
    finally:
        server.close()
        await server.wait_closed()
        if active:
            await asyncio.wait_for(asyncio.gather(*list(active), return_exceptions=True), 3.0)


@asynccontextmanager
async def client(binary: str, port: int, identity: str, directory: Path, mode: str, rounds: int = 1):
    process = await asyncio.create_subprocess_exec(
        binary, str(port), identity, str(directory), mode, str(rounds),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
    )
    try:
        yield process
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


async def line(process: asyncio.subprocess.Process) -> bytes:
    return (await asyncio.wait_for(process.stdout.readline(), 5.0)).rstrip(b"\n")


async def instruct(process: asyncio.subprocess.Process, instruction: bytes) -> None:
    process.stdin.write(instruction + b"\n")
    await process.stdin.drain()


def signed(message: dict) -> bytes:
    message["deviceMac"] = device_mac(SECRET, message)
    message["mac"] = message_mac(TOKEN, message)
    return json.dumps(message, separators=(",", ":")).encode()


def heartbeat() -> bytes:
    return signed({
        "msgType": "HEARTBEAT", "schemaVersion": "1.0", "deviceId": DEVICE,
        "timestampMs": int(time.time() * 1000), "stats": {"collectedTotal": 2},
    })


def event(sequence: int) -> bytes:
    return signed({
        "msgType": "SECURITY_EVENT", "schemaVersion": "1.1", "deviceId": DEVICE,
        "eventId": f"p02-tls-{sequence}", "timestampMs": int(time.time() * 1000), "category": "A2_FILE",
        "source": {"layer": "KERNEL_INOTIFY", "domain": "FS", "eventName": "FILE_CLOSE_WRITE"},
        "subject": {"pid": 782},
        "payload": {"filePath": "/data/local/tmp/p02-fixture", "witness": MARKER.decode() + "x" * 40000},
        "detection": {"severity": "LOW"},
    })


async def wait_until(check) -> None:
    async with asyncio.timeout(3.0):
        while not check():
            await asyncio.sleep(0.01)


@pytest.mark.asyncio
@pytest.mark.parametrize(("mode", "identity"), [("tls", "127.0.0.1"), ("mtls", "soc.fixture.test")])
async def test_encrypted_uplink_downlink_and_resumption(
    certificates: Path, tls_client_binary: str, tmp_path: Path, mode: str, identity: str
) -> None:
    directory = provision(tmp_path / "probe", certificates, client="client" if mode == "mtls" else None)
    async with listen(config(certificates, mode)) as server, recording_relay(server.bound_port) as (port, capture):
        async with client(tls_client_binary, port, identity, directory, mode, rounds=3) as process:
            assert await line(process) == b"TLS_READY resumed=0"
            await instruct(process, b"WRITE " + heartbeat())
            await instruct(process, b"WRITE " + event(1))
            await instruct(process, b"WRITE " + event(2))
            await wait_until(lambda: len(server.registry.get_ingested_events(device_id=DEVICE)) == 2)
            assert server.registry.get_session(DEVICE).connected

            await server.registry.send_command(
                device_id=DEVICE, command_id="p02-test-command",
                operations=[{"op": "UPDATE_WATCH_DIRS", "params": {"mode": "ADD", "dirs": ["/data/local/tmp"]}}],
                require_active_writer=True,
            )
            await instruct(process, b"READ")
            received = await line(process)
            assert received.startswith(b"DOWNLINK ")
            command = json.loads(received.removeprefix(b"DOWNLINK "))
            assert command["commandId"] == "p02-test-command"
            assert command["mac"] == command_mac(
                TOKEN, command["commandId"], command["timestampMs"], command["operations"], command.get("iocUpdate")
            )
            receipt = signed({
                "msgType": "COMMAND_RECEIPT", "schemaVersion": "1.0", "commandId": "p02-test-command",
                "deviceId": DEVICE, "timestampMs": int(time.time() * 1000), "allSucceeded": True,
                "results": [{"op": "UPDATE_WATCH_DIRS", "success": True, "errCode": 0, "readbackVerified": True}],
            })
            await instruct(process, b"WRITE " + receipt)
            await wait_until(lambda: server.registry.get_receipt("p02-test-command") is not None)
            assert server.registry.get_receipt("p02-test-command").verified

            await instruct(process, b"CLOSE")
            assert await line(process) == b"TLS_CLOSED"
            await wait_until(lambda: not server.registry.get_session(DEVICE).connected)

            await instruct(process, b"NEXT")
            assert await line(process) == b"TLS_READY resumed=1"
            await instruct(process, b"WRITE " + heartbeat())
            await wait_until(lambda: server.registry.get_session(DEVICE).connected)
            await instruct(process, b"CLOSE")
            assert await line(process) == b"TLS_CLOSED"

            # 同一个 CA 更新了 inode，也要清除旧上下文和票据。
            replacement = directory / "new.pem"
            shutil.copyfile(certificates / "root.pem", replacement)
            replacement.replace(directory / "ca.pem")
            await instruct(process, b"NEXT")
            assert await line(process) == b"TLS_READY resumed=0"
            await instruct(process, b"CLOSE")
            assert await line(process) == b"TLS_CLOSED"
            assert await asyncio.wait_for(process.wait(), 4.0) == 0

        assert len(capture) > 80000
        assert capture[0] == 0x16
        assert MARKER not in capture
        assert b"p02-test-command" not in capture
        assert b'"msgType"' not in capture


@pytest.mark.asyncio
@pytest.mark.parametrize(("scenario", "reason"), [
    ("wrong_ca", "certificate"),
    ("wrong_identity", "mismatch"),
    ("expired", "expired"),
    ("missing_ca", "ca.pem"),
    ("missing_key", "client.key"),
    ("insecure_key", "client.key"),
    ("wrong_client", "TLS readiness"),
    ("no_client", "TLS readiness"),
    ("server_not_mtls", "TLS readiness"),
    ("plaintext", "TLS handshake"),
])
async def test_rejects_invalid_peer(
    certificates: Path, tls_client_binary: str, tmp_path: Path, scenario: str, reason: str
) -> None:
    server_mode = "mtls" if scenario in {"missing_key", "insecure_key", "wrong_client", "no_client"} else "tls"
    client_mode = "mtls" if scenario != "no_client" and (server_mode == "mtls" or scenario == "server_not_mtls") else "tls"
    directory = provision(
        tmp_path / "probe", certificates, ca="other" if scenario == "wrong_ca" else "root",
        client=("wrong-client" if scenario == "wrong_client" else "client") if client_mode == "mtls" else None,
    )
    if scenario == "missing_ca":
        (directory / "ca.pem").unlink()
    if scenario == "missing_key":
        (directory / "client.key").unlink()
    if scenario == "insecure_key":
        (directory / "client.key").chmod(0o644)
    tls = (ProbeTlsConfig(mode="loopback-plain") if scenario == "plaintext" else
           config(certificates, server_mode, "expired" if scenario == "expired" else "server"))
    async with listen(tls) as server:
        identity = "wrong.fixture.test" if scenario == "wrong_identity" else "127.0.0.1"
        async with client(tls_client_binary, server.bound_port, identity, directory, client_mode) as process:
            result = await line(process)
            assert result.startswith(b"TLS_REJECT "), result
            assert reason.lower().encode() in result.lower(), result
            assert await asyncio.wait_for(process.wait(), 4.0) == 2
        assert server.registry.get_session(DEVICE) is None


@pytest.mark.asyncio
async def test_tls_preserves_application_auth_and_rejects_cleartext(
    certificates: Path, tls_client_binary: str, tmp_path: Path
) -> None:
    directory = provision(tmp_path / "probe", certificates)
    async with listen(config(certificates, "tls")) as server:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port)
        try:
            writer.write(heartbeat() + b"\n")
            await writer.drain()
            assert await asyncio.wait_for(reader.read(), 2.0) == b""
        finally:
            writer.close()
            await writer.wait_closed()
        assert server.registry.get_session(DEVICE) is None

        async with client(tls_client_binary, server.bound_port, "127.0.0.1", directory, "tls") as process:
            assert await line(process) == b"TLS_READY resumed=0"
            forged = json.loads(heartbeat())
            forged["deviceMac"] = "0" * 64
            forged["mac"] = message_mac(TOKEN, forged)
            await instruct(process, b"WRITE " + json.dumps(forged).encode())
            await instruct(process, b"READ")
            assert await line(process) == b""
            assert await asyncio.wait_for(process.wait(), 4.0) == 4
        assert server.registry.get_session(DEVICE) is None


@pytest.mark.asyncio
async def test_listener_fails_closed_on_bad_configuration(certificates: Path) -> None:
    for tls in (
        ProbeTlsConfig(),
        ProbeTlsConfig("tls", str(certificates / "server.pem"), str(certificates / "client.key")),
        ProbeTlsConfig("mtls", str(certificates / "server.pem"), str(certificates / "server.key")),
    ):
        server = OhosProbeTCPServer(port=0, tls_config=tls)
        await server.start()
        assert not server.is_running
        assert server.bind_error.startswith("Probe TLS configuration failed:")

    server = OhosProbeTCPServer(host="0.0.0.0", port=0, tls_config=ProbeTlsConfig(mode="loopback-plain"))
    await server.start()
    assert not server.is_running
    assert "loopback-plain requires a loopback bind" in server.bind_error
