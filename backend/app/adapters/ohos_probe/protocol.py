"""NDJSON wire framing and parsing for OpenHarmony EDR Probe (Section 5)."""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import zlib
from typing import Any

logger = logging.getLogger(__name__)

MAX_FRAME_BYTES = 256 * 1024  # 256 KiB (262144 bytes)
MAX_SPOOLED_FRAME_BYTES = MAX_FRAME_BYTES + 512
# 仅由 TLS 监听端发给探针，作为进入业务 NDJSON 协议的确认。
TLS_READY_FRAME = b'{"msgType":"TLS_READY","mutual":0}\n'
MTLS_READY_FRAME = b'{"msgType":"TLS_READY","mutual":1}\n'
KNOWN_MSG_TYPES = frozenset({
    "HEARTBEAT", "SECURITY_EVENT", "COMMAND", "COMMAND_RECEIPT", "EVIDENCE_CHUNK", "AGENT_REVIEW",
})

# A5: wire-format lockstep. Frames may carry an explicit ``wireVersion``; absent
# means the legacy v1 envelope. An unknown major version is rejected fail-closed
# rather than silently mis-parsed, so probe/SOC upgrades cannot drift silently.
SUPPORTED_WIRE_MAJOR_VERSIONS = frozenset({1})


def wire_version_ok(msg: dict[str, Any]) -> bool:
    raw = msg.get("wireVersion")
    if raw is None:
        return True  # legacy v1 envelope
    try:
        major = int(str(raw).split(".", 1)[0])
    except (TypeError, ValueError):
        return False
    return major in SUPPORTED_WIRE_MAJOR_VERSIONS


def normalize_ndjson_frame(payload: str | dict[str, Any]) -> str | None:
    """Serialize or normalize a payload into a single-line NDJSON frame ending with ``\\n``.

    Returns ``None`` if the frame is empty, contains embedded ``\\n``/``\\r`` inside
    the frame body, or exceeds ``MAX_FRAME_BYTES`` (including the trailing ``\\n``).
    """
    if isinstance(payload, dict):
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    elif isinstance(payload, str):
        raw = payload
    else:
        return None

    if not raw:
        return None

    # Strip one trailing \n and any trailing \r
    if raw.endswith("\n"):
        raw = raw[:-1]
    while raw.endswith("\r"):
        raw = raw[:-1]

    if not raw:
        return None

    # Reject if \n or \r appears inside the frame body
    if "\n" in raw or "\r" in raw:
        logger.warning("Dropping NDJSON frame with embedded CR/LF inside body")
        return None

    encoded = (raw + "\n").encode("utf-8")
    if len(encoded) > MAX_FRAME_BYTES:
        logger.warning(
            "Dropping NDJSON frame exceeding %d bytes (got %d bytes)",
            MAX_FRAME_BYTES,
            len(encoded),
        )
        return None

    return raw + "\n"


def parse_ndjson_line(
    line: str | bytes, *, max_frame_bytes: int = MAX_FRAME_BYTES, accept_spool: bool = False,
) -> dict[str, Any] | None:
    """Parse one NDJSON line into a validated message dict.

    Rules (Section 5):
    - Strip trailing ``\\n`` and ``\\r``.
    - Ignore empty lines (return ``None``).
    - Drop if ``\\n`` or ``\\r`` appears inside the frame body.
    - Drop if frame exceeds 256 KiB.
    - Unknown ``msgType`` or malformed JSON: log warning, drop, do not raise.
    """
    if isinstance(line, bytes):
        if len(line) > max_frame_bytes:
            logger.warning("Dropping oversized NDJSON line (%d bytes)", len(line))
            return None
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            logger.warning("Dropping invalid UTF-8 NDJSON line")
            return None
    else:
        if len(line.encode("utf-8")) > max_frame_bytes:
            logger.warning("Dropping oversized NDJSON line")
            return None
        text = line

    if text.endswith("\n"):
        text = text[:-1]
    while text.endswith("\r"):
        text = text[:-1]

    if not text:
        return None

    if "\n" in text or "\r" in text:
        logger.warning("Dropping NDJSON frame containing embedded newline/carriage-return")
        return None

    try:
        parsed = json.loads(text)
    except Exception:
        logger.warning("Dropping malformed JSON line from probe")
        return None

    if not isinstance(parsed, dict):
        logger.warning("Dropping non-object JSON line from probe")
        return None

    msg_type = parsed.get("msgType")
    if accept_spool and msg_type == "SPOOL_REPLAY":
        return parsed
    if not isinstance(msg_type, str) or msg_type not in KNOWN_MSG_TYPES:
        logger.warning("Dropping unknown msgType from probe: %r", msg_type)
        return None

    return parsed


def is_delivery_id(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def decode_replay(envelope: dict[str, Any]) -> dict[str, Any] | None:
    encoded = envelope.get("data")
    if envelope.get("codec") != "zlib" or not isinstance(encoded, str) or len(encoded) > MAX_SPOOLED_FRAME_BYTES:
        return None
    try:
        compressed = base64.b64decode(encoded, validate=True)
        inflater = zlib.decompressobj()
        data = inflater.decompress(compressed, MAX_SPOOLED_FRAME_BYTES + 1)
        if not inflater.eof or inflater.unconsumed_tail or inflater.unused_data or len(data) > MAX_SPOOLED_FRAME_BYTES:
            return None
    except (binascii.Error, ValueError, zlib.error):
        return None
    if not data.endswith(b"\n"):
        return None
    message = parse_ndjson_line(data, max_frame_bytes=MAX_SPOOLED_FRAME_BYTES)
    if (message is None or message["msgType"] not in {"SECURITY_EVENT", "COMMAND_RECEIPT"} or
            not is_delivery_id(message.get("deliveryId"))):
        return None
    return message


class NDJSONStreamParser:
    """Stateful byte-stream framer enforcing 256 KiB cap and ``\\n`` delimiter."""

    def __init__(self, *, max_frame_bytes: int = MAX_FRAME_BYTES, accept_spool: bool = False) -> None:
        self._max_frame_bytes = max_frame_bytes
        self._accept_spool = accept_spool
        self._buffer = bytearray()
        self._overflowed = False

    @property
    def buffer_size(self) -> int:
        return len(self._buffer)

    @property
    def overflowed(self) -> bool:
        """True after a frame exceeded the cap. The connection must be closed."""
        return self._overflowed

    def feed(self, chunk: bytes) -> list[dict[str, Any]]:
        """Append incoming bytes and extract complete frames before applying the cap.

        A chunk that contains a finished frame followed by an oversized tail still
        returns the finished frame. The oversized tail is discarded and
        ``overflowed`` is set so the caller closes the socket instead of treating
        the tail as the next frame.
        """
        if not chunk:
            return []

        messages: list[dict[str, Any]] = []
        pending = bytes(chunk)
        while pending:
            nl_index = pending.find(b"\n")
            if nl_index < 0:
                if len(self._buffer) + len(pending) > self._max_frame_bytes:
                    logger.warning(
                        "NDJSON stream buffer exceeded %d bytes; discarding partial frame",
                        self._max_frame_bytes,
                    )
                    self._buffer.clear()
                    self._overflowed = True
                else:
                    self._buffer.extend(pending)
                return messages
            piece = pending[: nl_index + 1]
            pending = pending[nl_index + 1 :]
            if len(self._buffer) + len(piece) > self._max_frame_bytes:
                logger.warning(
                    "NDJSON frame exceeded %d bytes; discarding it and closing the stream",
                    self._max_frame_bytes,
                )
                self._buffer.clear()
                self._overflowed = True
                return messages
            self._buffer.extend(piece)
            raw_line = bytes(self._buffer)
            self._buffer.clear()
            parsed = parse_ndjson_line(
                raw_line, max_frame_bytes=self._max_frame_bytes, accept_spool=self._accept_spool
            )
            if parsed is not None:
                messages.append(parsed)
            elif self._accept_spool and raw_line.strip():
                # 可靠流中的坏帧必须断开，避免对后续 ID 确认后掩盖这条未交付记录。
                self._overflowed = True
                return messages
        return messages
