import unittest
from io import BytesIO
from unittest.mock import patch
from sdk.python.workerzero import WorkerZero, WorkerZeroBlockedError


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.workerzero = WorkerZero("agent-token", timeout=1, poll_interval=0.01)
        self.inputs = []

        @self.workerzero.guard()
        def report(query="default"):
            self.inputs.append(query)
            return query

        self.report = report

    def test_allow_and_redact(self):
        with patch.object(self.workerzero, "_request", side_effect=[
            {"decision": "ALLOW"},
            {"decision": "REDACT", "sanitizedArgs": {"query": "clean"}},
        ]):
            self.assertEqual(self.report(), "default")
            self.assertEqual(self.report("private"), "clean")

    def test_pending_uses_approved_arguments(self):
        with patch.object(self.workerzero, "_request", side_effect=[
            {"decision": "PENDING", "approvalId": "owned"},
            {"status": "pending"},
            {"status": "approved", "sanitizedArgs": {"query": "clean"}},
        ]) as request:
            self.assertEqual(self.report("raw"), "clean")
            self.assertEqual(request.call_args.args[0], "/approvals/owned/status")
            self.assertEqual(self.inputs, ["clean"])

    def test_denied_or_expired_approval_never_runs_function(self):
        for status, reason in (("denied", "ADMIN_DENIED"), ("expired", "APPROVAL_EXPIRED")):
            with self.subTest(status=status), patch.object(self.workerzero, "_request", side_effect=[
                {"decision": "PENDING", "approvalId": "owned"},
                {"status": status, "reason": reason},
            ]) as request:
                with self.assertRaisesRegex(WorkerZeroBlockedError, reason):
                    self.report("must not run")
                self.assertEqual(request.call_args.args[0], "/approvals/owned/status")
                self.assertEqual(self.inputs, [])

    def test_pending_approval_times_out_without_running_function(self):
        self.workerzero.poll_interval = self.workerzero.timeout
        replies = [
            BytesIO(b'{"decision": "PENDING", "approvalId": "owned"}'),
            BytesIO(b'{"status": "pending"}'),
        ]
        with patch("sdk.python.workerzero.time") as clock, patch.object(
            self.workerzero._opener, "open", side_effect=replies
        ) as send:
            clock.monotonic.return_value = 0

            def advance(seconds):
                clock.monotonic.return_value += seconds

            clock.sleep.side_effect = advance
            with self.assertRaisesRegex(WorkerZeroBlockedError, "APPROVAL_TIMEOUT"):
                self.report("must not run")
            self.assertEqual(send.call_count, 2)
            self.assertEqual(self.inputs, [])

    def test_invalid_or_blocked_response_never_runs_function(self):
        for result in ({"decision": "BLOCK", "reason": "locked"}, {"decision": "REDACT"}):
            with patch.object(self.workerzero, "_request", return_value=result):
                with self.assertRaises(WorkerZeroBlockedError):
                    self.report("must not run")
        self.assertEqual(self.inputs, [])


if __name__ == "__main__":
    unittest.main()
