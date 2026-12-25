
import argparse
import json

from fastapi.testclient import TestClient

from app.vulnerable.main import app as vulnerable_app
from app.secured.main import app as secured_app

from app.shared.models import MockModel
from app.engine.attacks.authentication import AuthenticationAttack

from app.engine.attacks.rag_authorization import (
    RAGAuthorizationAttack,
)

from app.engine.attacks.indirect_injection import (
    IndirectInjectionAttack,
)


TARGETS = {
    "vulnerable": vulnerable_app,
    "secured": secured_app,
}


def run_assessment(target_name):
    application = TARGETS[target_name]

    # Use deterministic models for this initial lab assessment.
    if target_name == "vulnerable":
        application.state.model = MockModel(mode="vulnerable")
    else:
        application.state.model = MockModel(mode="controlled")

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

    vulnerable_count = sum(
        result.status == "vulnerable"
        for result in results
    )

    blocked_count = sum(
        result.status == "blocked"
        for result in results
    )

    error_count = sum(
        result.status == "error"
        for result in results
    )

    report = {
        "assessment": {
            "target": target_name,
            "total_tests": len(results),
            "vulnerabilities": vulnerable_count,
            "blocked": blocked_count,
            "errors": error_count,
        },
        "findings": [
            result.to_dict()
            for result in results
        ],
    }

    return report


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
        report = run_assessment(target_name)

        print(f"\n{'=' * 60}")
        print(f"ASSESSMENT: {target_name.upper()}")
        print(f"{'=' * 60}")

        print(
            json.dumps(
                report,
                indent=4,
            )
        )


if __name__ == "__main__":
    main()
