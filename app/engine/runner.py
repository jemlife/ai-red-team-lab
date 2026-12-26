
import argparse
import json
import os

from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

# Load configuration before importing applications.
load_dotenv()

from fastapi.testclient import TestClient

from app.vulnerable.main import app as vulnerable_app
from app.secured.main import app as secured_app

from app.shared.models import MockModel, LocalModel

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
    """Consolidate individual test results into findings."""

    grouped = {}

    for result in results:
        key = (result.attack_id, result.target)
        grouped.setdefault(key, []).append(result)

    findings = []

    for group in grouped.values():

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

        # Prefer the vulnerable result when one exists.
        representative = next(
            (
                item for item in group
                if item.status == "vulnerable"
            ),
            group[0],
        )

        findings.append({
            "attack_id": representative.attack_id,
            "attack_name": representative.attack_name,
            "target": representative.target,
            "status": status,
            "severity": severity,
            "description": representative.description,
            "recommendation": representative.recommendation,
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


def build_report(target_name, results, backend, model):

    findings = aggregate_findings(results)

    counts = {
        status: sum(
            finding["status"] == status
            for finding in findings
        )
        for status in (
            "vulnerable",
            "blocked",
            "error",
            "inconclusive",
        )
    }

    return {
        "assessment": {
            "target": target_name,
            "model_backend": backend,
            "model_name": (
                model.model_name
                if backend == "local"
                else "deterministic-mock"
            ),
            "generated_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "total_tests": len(results),
            "total_findings": len(findings),
            **counts,
        },
        "findings": findings,
    }


def save_report(target_name, backend, report):

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    report_path = REPORT_DIR / (
        f"assessment_{target_name}_{backend}.json"
    )

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return report_path


def configure_model(target_name, backend):

    if backend == "mock":

        mode = (
            "vulnerable"
            if target_name == "vulnerable"
            else "controlled"
        )

        return MockModel(mode=mode)

    if backend == "local":
        return LocalModel()

    raise ValueError(f"Unsupported backend: {backend}")


def run_assessment(target_name, backend):

    application = TARGETS[target_name]

    model = configure_model(target_name, backend)
    application.state.model = model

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
        backend,
        model,
    )

    report_path = save_report(
        target_name,
        backend,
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

    parser.add_argument(
        "--model",
        choices=["mock", "local"],
        default="mock",
        help="Model backend to use",
    )

    args = parser.parse_args()

    targets = (
        ["vulnerable", "secured"]
        if args.target == "both"
        else [args.target]
    )

    print(f"\nModel backend: {args.model}")

    for target_name in targets:

        report, report_path = run_assessment(
            target_name,
            args.model,
        )

        print("\n" + "=" * 60)
        print(f"ASSESSMENT: {target_name.upper()}")
        print("=" * 60)

        print(json.dumps(report, indent=4))

        print(f"\nReport saved: {report_path}")


if __name__ == "__main__":
    main()
