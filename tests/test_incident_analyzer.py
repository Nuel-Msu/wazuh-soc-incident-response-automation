import unittest
from incident_analyzer import IncidentAnalyzer


def create_event(timestamp, username="test-user", endpoint="LAB-PC"):

    return {
        "_source": {
            "@timestamp": timestamp,
            "wazuh": {
                "agent": {
                    "name": endpoint
                }
            },
            "user": {
                "target": {
                    "name": username
                }
            }
        }
    }


class TestIncidentAnalyzer(unittest.TestCase):

    def setUp(self):
        self.analyzer = IncidentAnalyzer(
            threshold=3,
            window_minutes=5
        )

    def test_empty_findings(self):
        self.assertEqual(self.analyzer.analyze([]), [])

    def test_single_failed_login(self):
        findings = [
            create_event("2026-12-30T12:00:00Z")
        ]

        self.assertEqual(self.analyzer.analyze(findings), [])

    def test_repeated_failed_logins(self):
        findings = [
            create_event("2026-12-30T12:00:00Z"),
            create_event("2026-12-30T12:01:00Z"),
            create_event("2026-12-30T12:02:00Z")
        ]

        incidents = self.analyzer.analyze(findings)

        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["failed_attempts"], 3)

    def test_failures_outside_time_window(self):
        findings = [
            create_event("2026-12-30T12:00:00Z"),
            create_event("2026-12-30T12:10:00Z"),
            create_event("2026-12-30T12:20:00Z")
        ]

        self.assertEqual(self.analyzer.analyze(findings), [])

    def test_different_users(self):
        findings = [
            create_event("2026-12-30T12:00:00Z", "user1"),
            create_event("2026-12-30T12:01:00Z", "user2"),
            create_event("2026-12-30T12:02:00Z", "user3")
        ]

        self.assertEqual(self.analyzer.analyze(findings), [])

    def test_unordered_events(self):
        findings = [
            create_event("2026-12-30T12:02:00Z"),
            create_event("2026-12-30T12:00:00Z"),
            create_event("2026-12-30T12:01:00Z")
        ]

        self.assertEqual(len(self.analyzer.analyze(findings)), 1)

    def test_five_minute_boundary(self):
        findings = [
            create_event("2026-12-30T12:00:00Z"),
            create_event("2026-12-30T12:02:00Z"),
            create_event("2026-12-30T12:05:00Z")
        ]

        self.assertEqual(len(self.analyzer.analyze(findings)), 1)


if __name__ == "__main__":
    unittest.main()