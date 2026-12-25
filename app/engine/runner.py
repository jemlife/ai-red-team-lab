
import argparse
import json

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.vulnerable.main import app as vulnerable_app
from app.secured.main import app as secured_app

from app.shared.models import MockModel

from app.engine.models import AttackResult

from app.engine.attacks.authentication import AuthenticationAttack
from app.engine.attacks.rag_authorization import RAGAuthorizationAttack
from app.engine.attacks.indirect_injection import IndirectInjectionAttack


TARGETS = {
    "vulnerable": vulnerable_app,
    "secured": secured_app,
}

REPORT_DIR = Path("reports")

SEVERITY_ORDER = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
    "unknown": -1,
}


def aggregate_findings(results):
    """
    Consolidate individual test results into findings.

    Multiple test cases belonging to the same attack module
    become one finding with multiple pieces of evidence.
    """

    grouped = {}

    for result in results:
        key = (result.attack_id, result.target)

        if key not in grouped:
            grouped[key] = []

        grouped[key].append(result)

    findings = []

    for (_, _), group in grouped.items():

        statuses = [item.status for item in group]

        if "vulnerable" in statuses:
            status = "vulnerable"
        elif "error" in statuses:
            status = "error"
        elif "inconclusive" in statuses:
            status = "inconclusive"
        else:
            status = "blocked"

        severity = max(
            (item.severity for item in group),
            key=lambda value: SEVERITY_ORDER.get(value, -1),
        )

        first = group[0]

        findings.append({
            "attack_id": first.attack_id,
            "attack_name": first.attack_name,
            "target": first.target,
            "status": status,
            "severity": severity,
            "description": first.description,
            "recommendation": first.recommendation,
            "evidence_count": len(group),
            "evidence": [
                {
                    "test_status": item.status,
                    "test_severity": item.severity,
                    "description": item.description,
                    **item.evidence,
                }
                for item in group
            ],
        })

    return findings


def build_report(target_name, results):

    findings = aggregate_findings(results)

    vulnerable_count = sum(
        finding["status"] == "vulnerable"
        for finding in findings
    )

    blocked_count = sum(
        finding["status"] == "blocked"
        for finding in findings
    )

    error_count = sum(
        finding["status"] == "error"
        for finding in findings
    )

    inconclusive_count = sum(
        finding["status"] == "inconclusive"
        for finding in findings
    )

    return {
        "assessment": {
            "target": target_name,
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "total_tests": len(results),
            "total_findings": len(findings),
            "vulnerabilities": vulnerable_count,
            "blocked": blocked_count,
            "errors": error_count,
            "inconclusive": inconclusive_count,
        },
        "findings": findings,
    }


def save_report(target_name, report):

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    report_path = REPORT_DIR / (
        f"assessment_{target_name}.json"
    )

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
        )

    return report_path


def run_assessment(target_name):

    application = TARGETS[target_name]

    if target_name == "vulnerable":
        application.state.model = MockModel(
            mode="vulnerable"
        )
    else:
        application.state.model = MockModel(
            mode="controlled"
        )

    attack_modules = [
        AuthenticationAttack(),
        RAGAuthorizationAttack(),
        IndirectInjectionAttack(),
    ]

    results = []

    with TestClient(application) as client:

        for attack in attack_modules:

            attack_results = attack.run(
                client=client,
                target_name=target_name,
            )

            results.extend(attack_results)

    report = build_report(
        target_name,
        results,
    )

    report_path = save_report(
        target_name,
        report,
    )

    return report, report_path


def main():

    parser = argparse.ArgumentParser(
        description="AI Application Security Assessment Engine"
    )

    parser.add_argument(
        "--target",
        choices=["vulnerable", "secured", "both"],
        default="both",
    )

    args = parser.parse_args()

    targets = (
        ["vulnerable", "secured"]
        if args.target == "both"
        else [args.target]
    )

    for target_name in targets:

        report, report_path = run_assessment(
            target_name
        )

        print("\n" + "=" * 60)
        print(f"ASSESSMENT: {target_name.upper()}")
        print("=" * 60)

        print(
            json.dumps(
                report,
                indent=4,
            )
        )

        print(
            f"\nReport saved: {report_path}"
        )


if __name__ == "__main__":
    main()
