from app.services.asset_identity import summarize_inventory_identity


def test_same_bundle_name_keeps_users_separate_and_unknown_is_explicit():
    result = summarize_inventory_identity(
        {
            "bundleInstances": {
                "100:com.example.app": {
                    "instanceKey": "100:com.example.app",
                    "name": "com.example.app",
                    "userId": 100,
                    "versionCode": 7,
                    "signatureState": "verified",
                },
                "101:com.example.app": {
                    "instanceKey": "101:com.example.app",
                    "name": "com.example.app",
                    "userId": 101,
                    "versionCode": 7,
                    "signatureState": "unsigned",
                },
                "unknown:com.example.other": {
                    "instanceKey": "unknown:com.example.other",
                    "name": "com.example.other",
                    "versionCode": 1,
                },
            },
            "scanId": "1-1",
        },
        "board-a",
    )
    assert result["scope"] == "mixed"
    assert result["asset_count"] == 3
    assert result["complete_count"] == 2
    assert result["unknown_count"] == 1
    assert result["duplicate_bundle_names"] == ["com.example.app"]
    assert len({item["asset_key"] for item in result["assets"]}) == 3


def test_legacy_inventory_never_claims_current_user():
    result = summarize_inventory_identity(
        {"bundles": {"com.example.legacy": 3}, "bundleDetails": {}}, "board-a"
    )
    assert result["state"] == "unknown"
    assert result["assets"][0]["user_id"] is None
    assert "user" in result["assets"][0]["missing_fields"]


def test_real_aggregate_and_stable_slot():
    for size in (48, 50):
        rows = {
            f"unknown:app.{i}": {
                "name": f"app.{i}",
                "userId": "unknown",
                "signatureState": "unknown",
                "versionCode": 1,
            }
            for i in range(size)
        }
        result = summarize_inventory_identity({"bundleInstances": rows}, "rk3.2", "a")
        assert result["scope"] == "device_aggregate"
        assert result["missing_fields"] == {"user": size, "signature": size}
    row = {"name": "app.a", "userId": 100, "versionCode": 1}

    def key(tenant):
        return summarize_inventory_identity(
            {"bundleInstances": {"100:app.a": row}}, "rk3.2", tenant
        )["assets"][0]["asset_key"]

    before = key("a")
    row.update(versionCode=2, signatureState="verified")
    assert before == key("a") != key("b")


def test_nullpool_implicit_reuse_is_quiet(monkeypatch, caplog):
    from app.db import session_provider as provider

    current = provider.SessionProvider("postgresql+asyncpg://localhost/test", pool="nullpool")
    monkeypatch.setattr(provider, "_provider", current)
    for _ in range(3):
        assert provider.get_session_provider() is current
    assert not caplog.records
    assert provider.get_session_provider(pool="pooled") is current
    assert "ignored" in caplog.text
