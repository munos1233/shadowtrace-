"""Shared secret redaction for external payloads, receipts, events, and logs."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_RE = re.compile(
    r"(?:password|passwd|pwd|secret|token|authorization|api[_-]?key|"
    r"access[_-]?key|auth[_-]?code|cookie|"
    r"credential|private[_-]?key|session[_-]?id|raw[_-]?(?:result|payload))",
    re.IGNORECASE,
)
_AUTH_SCHEME_RE = re.compile(
    r"(?P<prefix>\b(?:bearer|basic)\s+)(?P<secret>[A-Za-z0-9._~+/=-]{4,})",
    re.IGNORECASE,
)
_SENSITIVE_HEADER_RE = re.compile(
    r"(?P<prefix>\b(?:authorization|cookie)\b[\"']?\s*[:=]\s*)"
    r"(?P<value>[^,\r\n}]+)",
    re.IGNORECASE,
)
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?P<prefix>\b(?:password|passwd|pwd|secret|token|access[_-]?token|"
    r"refresh[_-]?token|api[_-]?key|access[_-]?key|auth[_-]?code|credential|session[_-]?id)"
    r"\b[\"']?\s*[:=]\s*)"
    r"(?P<secret>\"[^\"]*\"|'[^']*'|[^\s,;&}]+)",
    re.IGNORECASE,
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"(?![A-Za-z0-9_-])"
)
_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-(?:proj-)?[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|"
    r"AKIA[A-Z0-9]{16})(?![A-Za-z0-9])"
)
_URL_CREDENTIAL_RE = re.compile(
    r"(?P<scheme>\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^@/\s]+@",
    re.IGNORECASE,
)


def is_sensitive_key(key: object) -> bool:
    """Return whether a mapping key is secret-bearing by policy."""

    return bool(_SENSITIVE_KEY_RE.search(str(key)))


def redact_sensitive_text(value: str, *, replacement: str = REDACTED) -> str:
    """Redact conservative credential value patterns from free-form text."""

    cleaned = _URL_CREDENTIAL_RE.sub(
        lambda match: f"{match.group('scheme')}{replacement}@",
        value,
    )
    cleaned = _SENSITIVE_HEADER_RE.sub(
        lambda match: f"{match.group('prefix')}{replacement}",
        cleaned,
    )
    cleaned = _AUTH_SCHEME_RE.sub(
        lambda match: f"{match.group('prefix')}{replacement}",
        cleaned,
    )
    cleaned = _SECRET_ASSIGNMENT_RE.sub(
        lambda match: f"{match.group('prefix')}{replacement}",
        cleaned,
    )
    cleaned = _JWT_RE.sub(replacement, cleaned)
    return _KNOWN_TOKEN_RE.sub(replacement, cleaned)


# 旧探针补传在完成传输认证之后、构造原始快照和研判输入之前再次过滤。
# 仅匹配完整凭据名，保留 tokenId、签名摘要和合法进程标识。
_PROBE_KEYS = frozenset(
    """
token accesstoken refreshtoken bearertoken idtoken password passwd apikey xapikey secret
clientsecret authorization proxyauthorization cookie setcookie apisecret secretkey privatekey
sessiontoken sessionid pwd pass auth bearer credential credentials
accesskey accesskeysecret authcode
""".split()
)
_PROBE_KV = re.compile(r"""(?:^|[?#&;\s"'])(?P<key>[-\w.%]{1,96})\s*=\s*""")
_PROBE_VALUE = re.compile(r""""[^"]*(?:"|$)|'[^']*(?:'|$)|[^&#;\s"']*""")
_PROBE_OPTION = re.compile(r"""(?<!\S)(--[\w.-]+|-H)(?=\s|=|$)""")
_PROBE_USERINFO = re.compile(r"""(://)[^/?#\s"']+@""")


def _probe_key(key: str) -> bool:
    if len(key) > 96:
        return False
    return re.sub(r"[-_. ]", "", unquote(key)).lower() in _PROBE_KEYS


def _probe_option(text: str) -> bool:
    return (
        text == "-H"
        or text.lower() == "--header"
        or (text.startswith("--") and _probe_key(text[2:]))
    )


def sanitize_probe_event(frame: dict[str, Any]) -> dict[str, Any]:
    def mask_assignments(text: str) -> str:
        # 只跳过敏感值，普通参数中嵌套的 URL 仍要逐键检查。
        parts: list[str] = []
        cursor = 0
        for match in _PROBE_KV.finditer(text):
            if match.start() < cursor or not _probe_key(match["key"]):
                continue
            value = _PROBE_VALUE.match(text, match.end())
            parts.extend((text[cursor : match.end()], REDACTED))
            cursor = value.end() if value else match.end()
        return "".join(parts) + text[cursor:] if parts else text

    def clean(value: Any, field: str, depth: int) -> Any:
        if depth > 32:
            return REDACTED
        if isinstance(value, dict):
            return {
                key: REDACTED if _probe_key(key) else clean(item, key.lower(), depth + 1)
                for key, item in value.items()
            }
        if isinstance(value, list):
            result = []
            redact_next = False
            for item in value:
                result.append(REDACTED if redact_next else clean(item, field, depth + 1))
                redact_next = (
                    not redact_next
                    and field == "argv"
                    and isinstance(item, str)
                    and _probe_option(item)
                )
            return result
        if not isinstance(value, str):
            return value
        command = field.endswith("cmdline") or field in ("commandline", "detail", "matcheddetail")
        if not command and field not in ("argv", "environment", "env") and "://" not in value:
            return value
        if "://" in value:
            value = _PROBE_USERINFO.sub(r"\1" + REDACTED + "@", value)
        if "=" in value:
            value = mask_assignments(value)
        if command:
            for option in _PROBE_OPTION.finditer(value):
                if _probe_option(option[1]):
                    return value[: option.end()] + " " + REDACTED
        if command or field == "argv":
            value = _SENSITIVE_HEADER_RE.sub(lambda m: m["prefix"] + REDACTED, value)
        return value

    return {
        key: clean(value, key, 0) if key in ("subject", "payload", "detection") else value
        for key, value in frame.items()
    }


def sanitize_data(
    value: Any,
    *,
    replacement: str = REDACTED,
    max_depth: int = 32,
) -> Any:
    """Recursively redact secret keys and credential-shaped string values."""

    def _sanitize(item: Any, depth: int) -> Any:
        if depth > max_depth:
            return replacement
        if isinstance(item, Mapping):
            cleaned: dict[str, Any] = {}
            for key, nested in item.items():
                key_str = str(key)
                cleaned[key_str] = (
                    replacement if is_sensitive_key(key_str) else _sanitize(nested, depth + 1)
                )
            return cleaned
        if isinstance(item, list | tuple | set | frozenset):
            return [_sanitize(nested, depth + 1) for nested in item]
        if isinstance(item, str):
            return redact_sensitive_text(item, replacement=replacement)
        if isinstance(item, bytes):
            return redact_sensitive_text(
                item.decode("utf-8", errors="replace"),
                replacement=replacement,
            )
        return item

    return _sanitize(value, 0)


class RedactingFormatter(logging.Formatter):
    """Logging formatter that removes credential patterns from final output."""

    def format(self, record: logging.LogRecord) -> str:
        return redact_sensitive_text(super().format(record))


__all__ = [
    "REDACTED",
    "RedactingFormatter",
    "is_sensitive_key",
    "redact_sensitive_text",
    "sanitize_data",
    "sanitize_probe_event",
]
