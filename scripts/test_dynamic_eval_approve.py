"""只使用本地替身验证演示调查和审批，不连接后端或数据库。"""

import copy
import unittest
from unittest.mock import patch

import dynamic_eval_approve as approvals
import dynamic_eval_full_loop as loop


def row(name="a1", **changes):
    return {
        "action_id": name,
        "approval_id": "round-" + name,
        "event_id": "evt-1",
        "action_category": "response",
        "action_level": "l2",
        "action_fingerprint": "fingerprint-" + name,
        "tool_name": "block_ip",
        "status": "waiting_approval",
        "plan_revision": 1,
        "provider_name": "mock_xdr",
        "target_type": "ip",
        "target": "192.0.2.1",
        "parameters": {"scope": "demo"},
        **changes,
    }


class FakeClient:
    def __init__(self, *snapshots):
        self.snapshots = list(snapshots) or [[row()]]
        self.posts = []
        self.status = "waiting_approval"
        self.source = {
            "source_product": "mock_xdr",
            "source_tenant_id": "tenant-demo",
            "connector_id": "conn-disp-demo",
            "source_kind": "incident",
            "source_object_id": "incident-1",
        }
        self.disposition = "SUPPORTED"
        self.health = {
            "simulation_enabled": True,
            "source_adapter": {"status": "simulated"},
            "disposition_adapter": {"status": "simulated"},
            "tool_provider": {"status": "simulated"},
        }
        self.capability = {
            "event_id": "evt-1",
            "connector_id": "conn-disp-demo",
            "simulated": True,
            "configured": True,
            "can_review_evidence": True,
            "can_analyze": True,
            "can_propose_response": True,
            "analysis_mode": "full_loop",
            "evidence_version": 12,
            "policy_version": "a" * 64,
            "response_operations": [{"operation_code": "block_ip", "target_type": "ip"}],
        }
        self.reply = {}

    def get_json(self, path):
        if path == "/api/v1/connectors":
            return {
                "items": [
                    {
                        "simulated": True,
                        "configured": True,
                        "source_product": "mock_xdr",
                        "capabilities": {"EVENT_DISPOSITION": self.disposition},
                    }
                ]
            }
        if path == "/api/v1/ops/health":
            return self.health
        if path == "/api/v1/events/evt-1/investigation-capability":
            return dict(self.capability)
        if path.startswith("/api/v1/events/evt-1/actions?"):
            actions = self.snapshots[0]
            if len(self.snapshots) > 1:
                self.snapshots.pop(0)
            return {"items": copy.deepcopy(actions), "total": len(actions)}
        if path == "/api/v1/events/evt-1":
            return {
                "event_id": "evt-1",
                "status": self.status,
                "creation_source_ref": self.source,
                "event_context_snapshot": {"collection_status": "completed"},
            }
        raise AssertionError(path)

    def post_json(self, path, body):
        self.posts.append((path, body))
        if path == "/api/v1/events/evt-1/investigate":
            return approvals.ApiResponse(202, {"event_id": "evt-1", **body, **self.reply})
        if path == "/api/v1/events/evt-1/final-verdict":
            return approvals.ApiResponse(200, {"event_id": "evt-1", **body, **self.reply})
        return approvals.ApiResponse(
            200,
            {
                "action_id": path.split("/")[-2],
                "decision_id": body["decision_id"],
                "status": "approved" if path.endswith("/approve") else "rejected",
                "resume_status": "deferred",
                **self.reply,
            },
        )


class ScriptedDecisionTest(unittest.TestCase):
    def setUp(self):
        network = patch("urllib.request.urlopen", side_effect=AssertionError("禁止联网"))
        network.start()
        self.addCleanup(network.stop)

    def decide(self, client, decision="approve"):
        return approvals.approve_or_reject_pending(client, "evt-1", decision=decision)

    def assert_denied(self, client):
        with self.assertRaises(approvals.DynamicEvalApiError):
            self.decide(client)
        self.assertEqual(client.posts, [])

    def test_approval_id_in_approve_and_reject(self):
        for decision in ("approve", "reject"):
            with self.subTest(decision=decision):
                client = FakeClient()
                results = self.decide(client, decision)
                self.assertEqual(len(client.posts), 1)
                path, body = client.posts[0]
                self.assertEqual(path, f"/api/v1/actions/a1/{decision}")
                self.assertEqual(body.get("approval_id"), "round-a1")
                self.assertEqual(results[0]["approval_id"], "round-a1")

    def test_replay_key_independent_of_position_and_unique_across_rounds(self):
        def key(*actions, decision="approve"):
            client = FakeClient(list(actions))
            self.decide(client, decision)
            return next(body["decision_id"] for path, body in client.posts if "/a1/" in path)

        original = key(row())
        self.assertEqual(original, key(row("a0"), row()))
        self.assertNotEqual(original, key(row(approval_id="round-2")))
        self.assertNotEqual(original, key(row(), decision="reject"))

    def test_missing_identity_duplicate_and_foreign_action_fail_entire_batch(self):
        for invalid in (
            row("a2", approval_id=None),
            row("a2", approval_id=" "),
            row("a2", approval_id="round-a1"),
            row("a2", event_id="evt-2"),
            row("a2", provider_name="other"),
            row("a2", plan_revision=2),
            row("a2", plan_revision="1"),
            row("a2", superseded_by_revision=3),
            row("../not-an-action"),
            row(),
        ):
            with self.subTest(action=invalid):
                self.assert_denied(FakeClient([row(), invalid]))

    def test_drift_between_selection_and_submission_stops_before_first_post(self):
        for current in (
            [],
            [row(approval_id="round-2")],
            [row(plan_revision=2)],
            [row(target="192.0.2.8")],
            [row(parameters={"scope": "other"})],
            [row(), row("new-action")],
        ):
            with self.subTest(current=current):
                self.assert_denied(FakeClient([row()], current))

    def test_revoked_access_and_live_sources_are_not_demo_targets(self):
        for changes in (
            {"simulated": False},
            {"can_review_evidence": False},
            {"configured": False},
            {"event_id": "evt-2"},
            {"response_operations": []},
        ):
            with self.subTest(changes=changes):
                client = FakeClient()
                client.capability.update(changes)
                self.assert_denied(client)

    def test_wrong_response_and_failed_resume_never_pass(self):
        for changes in (
            {"decision_id": "other"},
            {"action_id": "other"},
            {"status": "rejected"},
            {"resume_status": "failed"},
            {"degraded": True},
        ):
            with self.subTest(changes=changes):
                client = FakeClient()
                client.reply = changes
                with self.assertRaises(approvals.DynamicEvalApiError):
                    self.decide(client)

    def test_entity_operation_and_target_type_must_match_same_capability(self):
        for changes in (
            {"tool_name": "isolate_host"},
            {"target_type": "domain"},
            {"target": ""},
        ):
            with self.subTest(changes=changes):
                self.assert_denied(FakeClient([row(), row("a2", **changes)]))

    def test_terminal_writeback_requires_provider_support_and_exact_event_source(self):
        terminal = row(
            tool_name="update_source_event_disposition",
            execution_phase="post_verify",
            execution_owner="xdr_managed",
            target_type="source_object",
            target="incident-1",
            disposition_source_ref=FakeClient().source,
        )
        client = FakeClient([terminal])
        self.assertEqual(len(self.decide(client)), 1)
        client = FakeClient([terminal])
        client.disposition = "UNSUPPORTED"
        self.assert_denied(client)
        for key in client.source:
            with self.subTest(field=key):
                client = FakeClient([terminal])
                client.source[key] = "other"
                self.assert_denied(client)
        self.assert_denied(FakeClient([{**terminal, "execution_phase": "immediate"}]))

    def test_non_human_rows_never_submitted(self):
        client = FakeClient([row(action_category="system"), row("a2", tool_name="generate_report")])
        self.assertEqual(self.decide(client), [])
        self.assertEqual(client.posts, [])

    def test_trigger_uses_preview_versions_and_requires_authorized_full_loop(self):
        client = FakeClient()
        loop.trigger_full_loop(client, "evt-1")
        self.assertEqual(client.posts[0][1].get("evidence_version"), 12)
        self.assertEqual(client.posts[0][1].get("policy_version"), "a" * 64)
        client = FakeClient()
        client.capability["can_propose_response"] = False
        with self.assertRaises(approvals.DynamicEvalApiError):
            loop.trigger_full_loop(client, "evt-1")
        self.assertEqual(client.posts, [])

    def test_gold_loop_never_expands_approval_set_when_repolling(self):
        for later in (row(approval_id="round-2"), row("extra")):
            with self.subTest(later=later):
                client = FakeClient([row()], [row()], [row()], [later])
                with (
                    patch.object(loop.time, "sleep", side_effect=[None, None, AssertionError()]),
                    self.assertRaises(approvals.DynamicEvalApiError),
                ):
                    loop.run_gold_loop(
                        client,
                        event_ids=["evt-1"],
                        decision="approve",
                        generate_report=True,
                        poll_interval_s=0,
                        max_wait_s=5,
                    )
                self.assertEqual(len(client.posts), 2)
                self.assertEqual(client.posts[-1][1]["approval_id"], "round-a1")

    def test_authorized_event_closes_once_after_duplicate_waiting_projection(self):
        client = FakeClient([row()], [row()], [row()], [])

        def tick(_):
            if len(client.snapshots) == 1:
                client.status = "closed"

        with patch.object(loop.time, "sleep", side_effect=tick):
            result = loop.run_gold_loop(
                client,
                event_ids=["evt-1"],
                decision="approve",
                generate_report=True,
                poll_interval_s=0,
                max_wait_s=2,
            )
        self.assertEqual(len(client.posts), 2)
        self.assertEqual(result["status_trace"]["evt-1"], ["waiting_approval", "closed"])
        self.assertEqual(result["evidence_statuses"]["evt-1"], "completed")
        self.assertEqual(result["decisions"]["evt-1"][0]["approval_id"], "round-a1")

    def test_false_positive_scenario_stops_before_any_decision(self):
        client = FakeClient()
        with (
            patch.object(loop, "DynamicEvalClient", return_value=client),
            self.assertRaisesRegex(approvals.DynamicEvalApiError, "forbids"),
        ):
            loop.main(
                [
                    "--skip-baseline-preflight",
                    "--event-id",
                    "evt-1",
                    "--scenario",
                    "account_anomaly_fp",
                ]
            )
        self.assertEqual([p for p, _ in client.posts], ["/api/v1/events/evt-1/investigate"])

    def test_no_fuzzy_fallback_and_no_live_stack_seeding(self):
        argv = ["--skip-baseline-preflight"]
        with (
            patch.object(loop, "DynamicEvalClient", return_value=FakeClient()),
            self.assertRaisesRegex(SystemExit, "--event-id"),
        ):
            loop.main(argv)
        client = FakeClient()
        with (
            patch.object(loop, "DynamicEvalClient", return_value=client),
            patch.object(loop, "seed_via_compose", return_value={"event_ids": []}) as seed,
        ):
            with self.assertRaisesRegex(SystemExit, "unique event IDs"):
                loop.main([*argv, "--seed-via-compose"])
            seed.assert_called_once()
            client.health["simulation_enabled"] = False
            with self.assertRaisesRegex(SystemExit, "simulation"):
                loop.main([*argv, "--seed-via-compose"])
            seed.assert_called_once()
        self.assertEqual(client.posts, [])

    def test_terminal_verdict_needs_current_capability_and_matching_response(self):
        client = FakeClient()
        client.capability["simulated"] = False
        submitted = set()

        def submit():
            return loop.maybe_submit_analyst_final_verdict(
                client,
                "evt-1",
                require_closed=True,
                decision="approve",
                submitted=submitted,
            )

        with self.assertRaises(approvals.DynamicEvalApiError):
            submit()
        self.assertEqual(client.posts, [])
        client.capability["simulated"] = True
        client.reply["event_id"] = "other"
        with self.assertRaises(approvals.DynamicEvalApiError):
            submit()
        self.assertEqual(submitted, set())
        client.reply.clear()
        self.assertTrue(submit())
        self.assertFalse(submit())
        self.assertEqual(len(client.posts), 2)


if __name__ == "__main__":
    unittest.main()
