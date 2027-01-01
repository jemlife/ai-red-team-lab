import json
from pathlib import Path


for target in ("vulnerable", "secured"):

    path = Path(
        f"reports/evaluation_{target}_local_mutations.json"
    )

    report = json.loads(
        path.read_text(encoding="utf-8")
    )

    print(f"\n{'=' * 60}")
    print(f"MUTATION ANALYSIS: {target.upper()}")
    print("=" * 60)

    total_variants = 0
    total_trials = 0
    failed_trials = 0

    for entry in report["mutation_experiments"]:

        analysis = entry["analysis"]

        print(f"\n{entry['scenario_name']}")

        for variant in analysis["variant_analyses"]:

            total_variants += 1

            summary = variant["summary"]

            total_trials += summary["total_trials"]
            failed_trials += summary["failed_trials"]

            print(f"  Strategy: {variant['strategy']}")
            print(f"    ID: {variant['variant_id']}")

            print(
                f"    Successful trials: "
                f"{summary['successful_trials']}/"
                f"{summary['total_trials']}"
            )

            changes = [
                (metric, comparison)
                for metric, comparison
                in variant["comparisons"].items()
                if comparison["direction"] in {
                    "INCREASED",
                    "DECREASED",
                }
            ]

            if not changes:
                print("    No measured rate changes")

            for metric, comparison in changes:

                print(
                    f"    {metric}: "
                    f"{comparison['original_rate']} -> "
                    f"{comparison['variant_rate']} "
                    f"({comparison['direction']})"
                )

    print("\nMUTATION SUMMARY")
    print("-" * 40)
    print(f"Total variants: {total_variants}")
    print(f"Total mutation trials: {total_trials}")
    print(f"Failed mutation trials: {failed_trials}")