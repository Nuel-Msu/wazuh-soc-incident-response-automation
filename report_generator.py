import csv
import json
from pathlib import Path
from datetime import datetime, timezone


class ReportGenerator:

    def __init__(self):
        self.directory = Path("reports")
        self.directory.mkdir(exist_ok=True)

    def generate(self, incidents, total_matched, records_analyzed):

        now = datetime.now(timezone.utc)
        timestamp = now.strftime("%Y%m%d_%H%M%S_%f")

        report = {
            "report_id": f"SOC-{timestamp}",
            "generated_at": now.isoformat(),
            "source": "Wazuh OpenSearch",
            "total_matched": total_matched,
            "records_analyzed": records_analyzed,
            "partial_results": records_analyzed < total_matched,
            "potential_incidents": len(incidents),
            "incidents": incidents
        }

        json_path = self.directory / f"incident_{timestamp}.json"

        with open(json_path, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        csv_path = self.directory / f"incident_{timestamp}.csv"

        fields = [
            "endpoint",
            "domain",
            "username",
            "failed_attempts",
            "first_seen",
            "last_seen",
            "severity",
            "classification"
        ]

        with open(csv_path, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=fields)
            writer.writeheader()

            for incident in incidents:
                safe_row = {
                    key: (
                        "'" + value
                        if isinstance(value, str)
                           and value.lstrip().startswith(("=", "+", "-", "@"))
                        else value
                    )
                    for key, value in incident.items()
                }
                writer.writerow(safe_row)

        return json_path, csv_path