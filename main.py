from getpass import getpass

from wazuh_client import WazuhClient
from incident_analyzer import IncidentAnalyzer
from report_generator import ReportGenerator


def main():

    password = getpass("Service account password: ")

    client = WazuhClient(password)
    analyzer = IncidentAnalyzer()
    reporter = ReportGenerator()

    print("Retrieving security findings...")

    results = client.get_failed_logins()
    findings = results["hits"]["hits"]
    total_matched = results["hits"]["total"]["value"]

    print("Analyzing security findings...")

    incidents = analyzer.analyze(findings)

    json_path, csv_path = reporter.generate(
        incidents,
        total_matched,
        len(findings)
    )

    print("\nSOC INCIDENT REPORT")
    print("-" * 40)
    print(f"Matched findings: {total_matched}")
    print(f"Records analyzed: {len(findings)}")
    print(f"Potential incidents: {len(incidents)}")
    print(f"JSON report: {json_path}")
    print(f"CSV report: {csv_path}")

    if len(findings) < total_matched:
        print("WARNING: Results are incomplete.")


if __name__ == "__main__":
    main()