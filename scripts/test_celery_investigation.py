"""离线验证 worker 冒烟脚本，所有 HTTP 响应均来自受控替身。"""

import json
import unittest
from unittest.mock import patch

import check_celery_investigation as smoke


class InvestigationSmokeTests(unittest.TestCase):
    def setUp(self):
        self.preview = {
            "event_id": "evt",
            "task_mode": "celery",
            "can_analyze": True,
            "can_review_evidence": True,
            "evidence_version": 7,
            "policy_version": "policy",
        }
        self.accepted = {
            "event_id": "evt",
            "task_mode": "celery",
            "task_id": "task",
            "intent_id": "intent",
            "include_response_execution": False,
            "generate_report": False,
        }
        self.done = {
            "event_id": "evt",
            "task_mode": "celery",
            "task_id": "task",
            "intent_id": "intent",
            "revision": 1,
            "intent_status": "terminal",
            "state": "SUCCESS",
            "event_status": "reporting",
        }
        self.detail = {
            "event": {"event_id": "evt", "status": "reporting"},
            "analysis_only_complete": True,
        }

    def exercise(self, *rows):
        stream = iter(rows)
        self.calls = []

        def request(path, code, body, timeout):
            self.assertTrue(0 < timeout <= 120)
            self.calls.append((path, code, body))
            return next(stream)

        with patch.object(smoke.time, "sleep"):
            smoke.check("evt", request)
        self.assertIsNone(next(stream, None))

    def test_authorized_preview_and_retry_follow_current_revision_only(self):
        first = self.done | {
            "state": "RETRY",
            "intent_status": "retry",
            "event_status": "new",
        }
        final = self.done | {"revision": 2, "task_id": "task2"}
        self.exercise(self.preview, self.accepted, first, final, final, self.detail)
        self.assertEqual(
            self.calls,
            [
                ("/events/evt/investigation-capability", 200, None),
                (
                    "/events/evt/investigate",
                    202,
                    {
                        "evidence_version": 7,
                        "policy_version": "policy",
                        "include_response_execution": False,
                        "generate_report": False,
                    },
                ),
                ("/investigation-intents/intent", 200, None),
                ("/investigation-intents/intent", 200, None),
                ("/tasks/task2", 200, None),
                ("/events/evt", 200, None),
            ],
        )

    def test_forbidden_or_background_preview_never_submits(self):
        for change in (
            {"event_id": "foreign"},
            {"can_analyze": False},
            {"can_review_evidence": False},
            {"evidence_version": True},
            {"policy_version": ""},
            {"task_mode": "background"},
        ):
            with self.subTest(change=change), self.assertRaises(smoke.SmokeError):
                self.exercise(self.preview | change)
            self.assertEqual(len(self.calls), 1)

    def test_false_success_does_not_pass(self):
        for change in (
            {
                "state": "SUCCESS",
                "intent_status": "skipped",
                "reason": "intent_missing",
            },
            {"state": "SKIPPED", "intent_status": "skipped"},
            {"state": "SUCCESS", "intent_status": "dead"},
            {"state": "SUCCESS", "intent_status": "started"},
            {"state": "FAILURE"},
            {"event_status": "failed"},
            {"event_status": "new"},
        ):
            with self.subTest(change=change), self.assertRaises(smoke.SmokeError):
                self.exercise(
                    self.preview,
                    self.accepted,
                    self.done | change,
                    self.done,
                    self.detail,
                )

    def test_event_task_intent_and_revision_must_agree(self):
        for change in (
            {"task_id": "other"},
            {"event_id": "other"},
            {"intent_id": "other"},
            {"task_mode": "background"},
            {"revision": True},
            {"revision": 0},
        ):
            for position in (2, 3):
                with (
                    self.subTest(change=change, position=position),
                    self.assertRaises(smoke.SmokeError),
                ):
                    rows = [
                        self.preview,
                        self.accepted,
                        self.done,
                        self.done,
                        self.detail,
                    ]
                    rows[position] = self.done | change
                    self.exercise(*rows)
        for change in (
            {"analysis_only_complete": False},
            {"event": {"event_id": "evt", "status": "closed"}},
        ):
            with self.subTest(change=change), self.assertRaises(smoke.SmokeError):
                self.exercise(
                    self.preview,
                    self.accepted,
                    self.done,
                    self.done,
                    self.detail | change,
                )

    def test_stale_or_hidden_revision_rejected(self):
        first = self.done | {
            "revision": 2,
            "intent_status": "enqueued",
            "state": "PENDING",
        }
        for change in (
            {"revision": 1},
            {"revision": 2, "task_id": "other"},
            {"revision": 3},
        ):
            with self.subTest(change=change), self.assertRaises(smoke.SmokeError):
                self.exercise(self.preview, self.accepted, first, self.done | change)

    def test_deadline_applies_across_all_requests(self):
        timer = patch.object(
            smoke.time, "monotonic", side_effect=[0, 1, 2, 3, 4, 5, 121]
        )
        with timer, self.assertRaisesRegex(smoke.SmokeError, "120"):
            self.exercise(self.preview, self.accepted, self.done)

    def test_mismatched_acceptance_stops_before_polling(self):
        for change in (
            {"event_id": "other"},
            {"task_mode": "background"},
            {"task_id": ""},
            {"intent_id": None},
            {"generate_report": True},
            {"include_response_execution": True},
        ):
            with self.subTest(change=change), self.assertRaises(smoke.SmokeError):
                self.exercise(self.preview, self.accepted | change)

    def test_local_transport_is_authenticated_and_never_follows_redirect(self):
        with patch.object(smoke.http.client, "HTTPConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 202
            response.read.return_value = json.dumps(self.accepted).encode()
            api = smoke.local_api(8111, "smoke-analyst")
            self.assertEqual(
                api("/events/evt/investigate", 202, {"flag": False}, 5), self.accepted
            )
            conn.assert_called_once_with("127.0.0.1", 8111, timeout=5)
            method, path, raw, headers = conn.return_value.request.call_args.args
            self.assertEqual(
                (method, path, json.loads(raw)),
                ("POST", "/api/v1/events/evt/investigate", {"flag": False}),
            )
            self.assertEqual(headers["Authorization"], "Bearer smoke-analyst")
            self.assertTrue(headers["Idempotency-Key"])
            response.status = 307
            with self.assertRaisesRegex(smoke.SmokeError, "307"):
                api("/events/evt/investigate", 202, {"flag": False}, 5)
            self.assertEqual(conn.return_value.request.call_count, 2)


if __name__ == "__main__":
    unittest.main()
