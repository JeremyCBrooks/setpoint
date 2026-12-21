"""Exercise credential loss across separate real watcher invocations."""
import json
import os
import unittest
from unittest.mock import patch

from . import test_operational_safety as fixtures


class Destinations(unittest.TestCase):
    def test_inactive_destinations_retry_only_eligible_alerts_on_recovery(self):
        for missing, exploited, waiting, accepted in (
            ("TOKEN", True, ["incident_io"], ["slack", "incident_io"]),
            ("HOOK", True, ["slack"], ["incident_io", "slack"]),
            ("HOOK", False, ["slack"], ["slack"]),
            ("TOKEN", False, [], ["slack"]),
        ):
            with self.subTest(missing=missing, exploited=exploited):
                run = fixtures.OperationalSafety()
                run.setUp()
                try:
                    run.settings["delivery"] = {
                        "slack": {"enabled": True, "webhook_env": "HOOK"},
                        "incident_io": {"enabled": True, "webhook_url": "https://api.incident.io/events",
                                        "token_env": "TOKEN", "exploited_only": True},
                        "teams": {"enabled": False, "webhook_env": "UNUSED"},
                    }
                    run.facts = [fixtures.sa.fact("feed", "CVE-2026-7777", [("Acme", "Widget")],
                                                 "Example", cvss=9.5, exploited_sources=["kev"] if exploited else [])]
                    env = {"HOOK": "https://example.invalid/slack", "TOKEN": "fake"}
                    with patch.dict(os.environ, env), patch.object(fixtures.sa, "post_json") as post:
                        os.environ.pop(missing)
                        run.invoke()
                        queues = json.loads(run.state.read_bytes())["pending"]
                        self.assertEqual(sorted(queues), waiting)
                        if waiting:
                            event = queues[waiting[0]][0]
                            self.assertEqual(event["destinations"], sorted(accepted))
                            self.assertEqual(event["queued_at"], fixtures.NOW.isoformat())
                        self.assertEqual(run.invoke("--health"), 1)
                        run.facts = []
                        os.environ.update(env)
                        for _ in range(2):
                            self.assertEqual(run.invoke(), 0, run.output)
                        self.assertEqual(json.loads(run.state.read_bytes())["pending"], {})
                        self.assertEqual(["slack" if call.args[0] == env["HOOK"] else "incident_io"
                                          for call in post.call_args_list], accepted)
                finally:
                    run.doCleanups()
