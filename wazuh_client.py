from getpass import getpass
from pathlib import Path

import requests


BASE_URL = "https://127.0.0.1:19200"
INDEX = "wazuh-findings-v5-system-activity"
CA_CERT = Path(__file__).resolve().parent / "indexer-ca.pem"
USERNAME = "soc_automation"


class WazuhClient:

    def __init__(self, password):
        self.session = requests.Session()
        self.session.auth = (USERNAME, password)
        self.session.verify = str(CA_CERT)
        self.session.trust_env = False

    def get_findings_count(self):
        response = self.session.get(
            f"{BASE_URL}/{INDEX}/_count",
            timeout=30,
            allow_redirects=False
        )

        response.raise_for_status()
        return response.json()["count"]

    def get_failed_logins(self):
        query = {
            "size": 100,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"event.code": "4625"}},
                        {"range": {
                            "@timestamp": {"gte": "now-7d"}
                        }}
                    ]
                }
            },
            "sort": [
                {"@timestamp": {"order": "desc"}}
            ]
        }

        response = self.session.post(
            f"{BASE_URL}/{INDEX}/_search",
            json=query,
            timeout=30,
            allow_redirects=False
        )

        response.raise_for_status()
        return response.json()


if __name__ == "__main__":
    password = getpass("Enter service account password: ")
    client = WazuhClient(password)

    count = client.get_findings_count()
    print(f"Total security findings: {count}")

    results = client.get_failed_logins()

    print(
        f"Failed logins in the last 7 days: "
        f"{results['hits']['total']['value']}"
    )

    print(
        f"Records retrieved: {len(results['hits']['hits'])}"
    )