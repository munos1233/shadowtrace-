"""清单仅说明本次返回的包和已知用户，不能证明未列出用户的卸载或文件完整性。"""

import hashlib
import json
from collections import Counter
from typing import Any


def summarize_inventory_identity(
    snapshot: dict[str, Any], device_id: str, tenant_id: str = ""
) -> dict[str, Any]:
    instances = snapshot.get("bundleInstances")
    if not isinstance(instances, dict):
        # 旧版只有按包聚合的投影，不能恢复用户。
        details = snapshot.get("bundleDetails") or {}
        instances = {
            f"unknown:{name}": {
                "name": name,
                "versionCode": version,
                "signatureState": (details.get(name) or {}).get("signatureState"),
            }
            for name, version in (snapshot.get("bundles") or {}).items()
        }
    assets = []
    missing = Counter()
    users = set()
    for key, item in instances.items():
        name = item["name"]
        user = item.get("userId")
        fields = []
        if type(user) is not int or user < 0:
            user = None
            fields.append("user")
        else:
            users.add(user)
        version = item.get("versionCode")
        if type(version) is not int or version < 0:
            version = None
            fields.append("version")
        signature = item.get("signatureState")
        if signature not in ("signed", "verified", "unverified", "invalid", "unsigned"):
            signature = "unknown"
            fields.append("signature")
        # 用户、设备和包名定义清单槽位。升级、重启与签名状态变化均不改键。
        material = json.dumps([tenant_id, device_id, user, name], separators=(",", ":"))
        assets.append(
            {
                "asset_key": "asset:" + hashlib.sha256(material.encode()).hexdigest()[:32],
                "source_instance_key": key,
                "user_id": user,
                "bundle_name": name,
                "version_code": version,
                "reported_signature_state": signature,
                "missing_fields": fields,
                "identity_state": "unknown"
                if user is None
                else "partial"
                if fields
                else "complete",
            }
        )
        missing.update(fields)
    names = Counter(item["bundle_name"] for item in assets)
    counts = Counter(item["identity_state"] for item in assets)
    return {
        "source": "probe_inventory_snapshot",
        "scope": "device_aggregate"
        if not users
        else "mixed"
        if missing["user"]
        else "device_user_install",
        "boot_id": snapshot.get("bootId"),
        "state": "unknown" if not users else "partial" if missing else "complete",
        "asset_count": len(assets),
        "complete_count": counts["complete"],
        "partial_count": counts["partial"],
        "unknown_count": counts["unknown"],
        "users": sorted(users),
        "duplicate_bundle_names": sorted(name for name, count in names.items() if count > 1),
        "missing_fields": dict(missing),
        "assets": assets,
    }
