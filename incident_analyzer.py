from collections import defaultdict
from datetime import datetime, timedelta
from getpass import getpass

from wazuh_client import WazuhClient


class IncidentAnalyzer:

    def __init__(self, threshold=3, window_minutes=5):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)

    def analyze(self, findings):
        grouped = defaultdict(list)
        incidents = []

        for finding in findings:
            data = finding["_source"]

            agent = data.get("wazuh", {}).get("agent", {})
            endpoint = agent.get("name", "Unknown")

            target = data.get("user", {}).get("target", {})
            username = target.get("name")
            domain = target.get("domain", "")

            if not username or username == "-":
                continue

            timestamp = datetime.fromisoformat(
                data["@timestamp"].replace("Z", "+00:00")
            )

            key = (endpoint, domain, username)
            grouped[key].append(timestamp)

        for (endpoint, domain, username), times in grouped.items():

            times.sort()
            left = 0
            peak = 0
            first_seen = None
            last_seen = None

            for right, timestamp in enumerate(times):

                while timestamp - times[left] > self.window:
                    left += 1

                count = right - left + 1

                if count > peak:
                    peak = count
                    first_seen = times[left]
                    last_seen = timestamp

            if peak >= self.threshold:
                incidents.append({
                    "endpoint": endpoint,
                    "domain": domain,
                    "username": username,
                    "failed_attempts": peak,
                    "first_seen": first_seen.isoformat(),
                    "last_seen": last_seen.isoformat(),
                    "severity": "medium",
                    "classification": "Requires investigation"
                })

        return incidents


if __name__ == "__main__":
    password = getpass("Service account password: ")

    client = WazuhClient(password)
    results = client.get_failed_logins()
    findings = results["hits"]["hits"]

    analyzer = IncidentAnalyzer()
    incidents = analyzer.analyze(findings)

    print(f"Records analyzed: {len(findings)}")
    print(f"Potential incidents: {len(incidents)}")

    for incident in incidents:
        print("-" * 50)
        for key, value in incident.items():
            print(f"{key}: {value}")