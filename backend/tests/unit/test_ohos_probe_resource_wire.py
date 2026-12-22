"""真实探针发送线程连接本机 TLS，验证旧 ACK 不能删除磁盘队列。"""

import asyncio
import json
import os
import re
import ssl

import pytest
from test_ohos_probe_tls import certificates as certificates
from test_ohos_probe_tls import provision

from app.adapters.ohos_probe.command import device_mac, message_mac
from app.adapters.ohos_probe.protocol import decode_replay


@pytest.mark.skipif(
    not os.getenv("EDR_RESOURCE_BIN"), reason="由 test_probe_resources.sh 提供客户端"
)
@pytest.mark.parametrize("mixed", [False, True], ids=["replay", "live"])
async def test_replay_connection(tmp_path, certificates, mixed):
    provision(tmp_path / "tls", certificates)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certificates / "server.pem", certificates / "server.key")
    attempts, committed, errors = [], {}, []
    count = 512

    async def accept(reader, writer):
        attempt = len(attempts)
        attempts.append([])
        try:
            writer.write(b'{"msgType":"TLS_READY","mutual":0}\n')
            await writer.drain()
            while data := await reader.readline():
                envelope = json.loads(data)
                replay = envelope["msgType"] == "SPOOL_REPLAY"
                row = decode_replay(envelope) if replay else envelope
                assert row and row["mac"] == message_mac("resource-fixture-token", row)
                assert row["deviceMac"] == device_mac("0123456789abcdef0123456789abcdef", row)
                key = row["deliveryId"]
                attempts[attempt].append(key)
                # 首连故意返回错误 ID，重连必须从同一个交付记录继续。
                if attempt == 0:
                    key = "a" * 64
                else:
                    assert key not in committed
                    identity = row.get("eventId") or row["commandId"]
                    assert replay == identity.startswith("replay-")
                    committed[key] = identity
                    if mixed and len(committed) == 16:
                        # 阻止旧在途队列继续排空，等两条实时记录分别完成磁盘提交。
                        (tmp_path / "inject").touch()
                        async with asyncio.timeout(5):
                            while not (tmp_path / "injected").exists():
                                await asyncio.sleep(0.01)
                ack = {"msgType": "UPLINK_ACK", "deliveryId": key, "status": "committed"}
                writer.write(json.dumps(ack).encode() + b"\n")
                await writer.drain()
                if attempt == 0:
                    return
        except Exception as exc:
            errors.append(exc)
        finally:
            writer.close()

    async with await asyncio.start_server(accept, "127.0.0.1", 0, ssl=ctx) as server:
        port = server.sockets[0].getsockname()[1]
        env = {**os.environ, "PROBE_TEST_PORT": str(port)}
        env.pop("PROBE_MIXED", None)
        if mixed:
            env["PROBE_MIXED"] = "1"
        child = await asyncio.create_subprocess_exec(
            os.environ["EDR_RESOURCE_BIN"],
            "--tls",
            str(count),
            cwd=tmp_path,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            raw, _ = await asyncio.wait_for(child.communicate(), 30)
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()
        out = raw.decode()
        print(out)
        assert not errors, errors
        assert child.returncode == 0 and "WIRE_CLIENT_PASS" in out
    assert len(attempts) == 2 and attempts[0][0] == attempts[1][0]
    values = list(committed.values())
    assert [v for v in values if v.startswith("replay-")] == [f"replay-{i}" for i in range(count)]
    if mixed:
        # 允许填满原在途窗口的普通帧先完成，保护通道不等待 512 条旧数据排空。
        alert, receipt = (values.index(key) + 1 for key in ("live-alert", "live-receipt"))
        assert 16 < min(alert, receipt) <= max(alert, receipt) <= 16 + 8 + 2
        print(f"LIVE_PRIORITY_PASS injected=16 alert={alert} receipt={receipt} callbacks=1")
        count += 2
    assert len(committed) == count
    if "UplinkWrite" in out:
        writes = int(re.search(r"UplinkWrite calls=(\d+)", out)[1])
        tx = int(re.search(r"AckCommit calls=(\d+)", out)[1])
        assert 0 < writes < count and 0 < tx < count
        assert f"committed={count}" in out
        print(f"TLS_RESOURCES_PASS rows={count} writes={writes} commits={tx} replays=1")
