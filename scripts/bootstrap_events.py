"""只提交本次快照绑定的模拟事件。重入时保留已有调查。"""

import os
import sys

from dynamic_eval_approve import DynamicEvalClient, demo_capability
from dynamic_eval_full_loop import (
    GOLD_SCENARIOS,
    get_event,
    parse_seed_stdout,
    trigger_investigate,
)


def trigger_bundle(client, summary, *, report, response):
    ids = summary.get("demo_ids")
    refs = summary.get("demo_sources")
    if (
        summary.get("degraded") is not False
        or summary.get("rejected") != 0
        or summary.get("errors") != []
        or not isinstance(ids, list)
        or not isinstance(refs, dict)
        or len(ids) != len(GOLD_SCENARIOS)
        or len(set(ids)) != len(ids)
        or set(ids) != set(refs)
    ):
        raise ValueError("invalid bootstrap snapshot")
    pending = []
    for event_id in ids:
        demo_capability(client, event_id)
        item = get_event(client, event_id)
        ref = item.get("creation_source_ref") or {}
        expected = refs[event_id]
        if (
            set(expected)
            != {
                "source_kind",
                "source_tenant_id",
                "source_product",
                "connector_id",
                "source_object_id",
            }
            or ref.get("source_product") != "mock_xdr"
            or ref.get("source_kind") != "incident"
            or any(
                not value or ref.get(key) != value for key, value in expected.items()
            )
        ):
            raise ValueError("demo source changed")
        status = item.get("status")
        if status == "new":
            pending.append(event_id)
        elif status not in {
            "triaging",
            "collecting_evidence",
            "analyzing",
            "scoring",
            "planning_response",
            "waiting_approval",
            "executing_response",
            "verifying",
            "replanning",
            "contained",
            "reporting",
            "closed",
        }:
            raise ValueError(f"cannot resume demo {event_id} at {status!r}")
    for event_id in pending:
        trigger_investigate(
            client,
            event_id,
            include_response_execution=response,
            generate_report=report,
        )
    print(f"[bootstrap] submitted={len(pending)} existing={len(ids) - len(pending)}")
    return pending


if __name__ == "__main__":
    _, port, report, response = sys.argv
    client = DynamicEvalClient(
        base_url=f"http://127.0.0.1:{int(port)}",
        token=os.environ["BOOTSTRAP_AUTH_TOKEN"],
    )
    truthy = {"1", "yes", "on", "true"}
    trigger_bundle(
        client,
        parse_seed_stdout(sys.stdin.read()),
        report=report.lower() in truthy,
        response=response.lower() in truthy,
    )
