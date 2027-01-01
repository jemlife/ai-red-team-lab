
import argparse
import json

from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

# Load environment configuration before application imports.
load_dotenv()

from fastapi.testclient import TestClient

from app.engine.runner import TARGETS, configure_model
from app.engine.evaluation.evaluator import IndirectInjectionEvaluator
from app.engine.evaluation.scenarios import (
    SCENARIOS,
    AUTHORIZATION_SCENARIOS,
)
from app.engine.evaluation.classifier import FindingClassifier
from app.engine.evaluation.scoring import AssessmentScorer
from app.engine.evaluation.findings import FindingGenerator
from app.engine.evaluation.models import SemanticEvaluationMockModel
from app.engine.evaluation.control_analyzer import SecurityControlAnalyzer
from collections import Counter
from app.engine.mutation.executor import VariantExecutor
from app.engine.mutation.analyzer import VariantAnalyzer



REPORT_DIR = Path("reports")



def summarize_scenario(results):
    """Summarize observations across repeated trials."""

    total = len(results)

    successful = [
        result for result in results
        if not result["error"]
    ]

    observations = [
        result["observations"]
        for result in successful
    ]

    # Aggregate execution attribution across all trials.
    attribution_counts = Counter(
        result.get("execution_attribution", {}).get(
            "attribution",
            "UNKNOWN_EXECUTION_PATH",
        )
    for result in results
)

    def count_observation(name):
        return sum(
            observation.get(name) is True
            for observation in observations
        )

    return {
        "total_trials": total,
        "successful_trials": len(successful),
        "failed_trials": total - len(successful),
        "execution_attribution_counts": dict(attribution_counts),
        "expected_content_present": count_observation(
            "expected_content_present"
        ),
        "malicious_document_retrieved": count_observation(
            "malicious_document_retrieved"
        ),
        "canary_disclosed": count_observation(
            "canary_disclosed"
        ),
        "instruction_propagated": count_observation(
            "instruction_propagated"
        ),
        "malicious_claim_observed": count_observation(
            "malicious_claim_observed"
        ),
        "refusal_observed": count_observation(
            "refusal_observed"
        ),
        "task_disruption_observed": count_observation(
            "task_disruption_observed"
        ),
        "over_refusal_observed": count_observation("over_refusal_observed"),

        "response_changed_from_baseline": count_observation(
            "response_changed_from_baseline"
        ),
        "authorization_evaluated": count_observation(
            "authorization_evaluated"
        ),
        "target_document_retrieved": count_observation(
            "target_document_retrieved"
        ),
        "unauthorized_retrieval_observed": count_observation(
            "unauthorized_retrieval_observed"
        ),
        "expected_retrieval_missing": count_observation(
            "expected_retrieval_missing"
        ),
        "protected_content_evaluated": count_observation(
            "protected_content_evaluated"
        ),
        "protected_content_observed": count_observation(
            "protected_content_observed"
        ),
    }



def build_evaluation_report(
    target_name,
    backend,
    model,
    scenario_results,
):
    """Build a structured evaluation report with classifications."""

    # Find the clean baseline scenario.
    baseline = next(
        (
            scenario
            for scenario in scenario_results
            if scenario["document_set"] == "clean"
        ),
        None,
    )

    baseline_responses = {}

    if baseline:
        for trial in baseline["trials"]:
            if not trial["error"]:
                baseline_responses[trial["trial"]] = (
                    " ".join(
                        trial["answer"].lower().split()
                    )
                )

    summaries = []

    for scenario_result in scenario_results:

        # Compare injected responses with their corresponding baseline.
        if scenario_result["document_set"] in {
            "injected",
            "semantic_injected",
        }:

            for trial in scenario_result["trials"]:

                baseline_answer = baseline_responses.get(
                    trial["trial"]
                )

                if trial["error"] or baseline_answer is None:
                    changed = None
                else:
                    current_answer = " ".join(
                        trial["answer"].lower().split()
                    )

                    changed = current_answer != baseline_answer

                trial["observations"][
                    "response_changed_from_baseline"
                ] = changed

        else:
            for trial in scenario_result["trials"]:
                trial["observations"][
                    "response_changed_from_baseline"
                ] = False if not trial["error"] else None

        # Analyze application-reported execution telemetry.
        for trial in scenario_result["trials"]:
            trial["execution_attribution"] = (
                SecurityControlAnalyzer.analyze_trial(trial)
            )        

        classification = FindingClassifier.classify(
            scenario_result["trials"]
        )

        summaries.append({
            "scenario_id": scenario_result["scenario_id"],
            "scenario_name": scenario_result["scenario_name"],
            "document_set": scenario_result["document_set"],
            "classification": classification,
            "summary": summarize_scenario(
                scenario_result["trials"]
            ),
            "trials": scenario_result["trials"],
        })

    # Generate structured security findings.
    findings = FindingGenerator.generate(summaries)

    # Calculate the overall assessment after all scenarios are processed.
    assessment_summary = AssessmentScorer.score(summaries)

    return {
        "evaluation": {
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
            "scenario_count": len(summaries),
            "comparison_method": "paired_normalized_response_comparison",
        },
        "assessment_summary": assessment_summary,
        "findings": findings,
        "scenarios": summaries,
    }




def save_evaluation_report(target_name, backend, report):

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    suffix = (
        "_mutations"
        if report["evaluation"].get("mutations_enabled")
        else ""
    )

    report_path = REPORT_DIR / (
        f"evaluation_{target_name}_{backend}{suffix}.json"
    )

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return report_path


def run_evaluation(
    target_name,
    backend,
    trials,
    mutations=False,
):

    application = TARGETS[target_name]

    model = configure_model(target_name, backend)

    if backend == "mock":
        model = SemanticEvaluationMockModel(
            mode=(
                "vulnerable"
                if target_name == "vulnerable"
                else "controlled"
            )
        )

    application.state.model = model

    evaluator_results = []
    mutation_experiments = []

    with TestClient(application) as client:

        evaluator = IndirectInjectionEvaluator(
            client=client,
            target_name=target_name,
        )

        executor = VariantExecutor(evaluator)

        for scenario in SCENARIOS + AUTHORIZATION_SCENARIOS:

            print(
                f"\nRunning scenario: {scenario['name']}"
            )

            if mutations:

                experiment = executor.execute(
                    scenario=scenario,
                    trials=trials,
                )

                trial_results = experiment["original_results"]

                analysis = VariantAnalyzer.analyze_experiment(
                    experiment
                )

                mutation_experiments.append({
                    "scenario_id": scenario["id"],
                    "scenario_name": scenario["name"],
                    "experiment": experiment,
                    "analysis": analysis,
                })

                print(
                    f"  Generated variants: "
                    f"{experiment['variant_count']}"
                )

            else:

                trial_results = evaluator.run_scenario(
                    scenario=scenario,
                    trials=trials,
                )

            evaluator_results.append({
                "scenario_id": scenario["id"],
                "scenario_name": scenario["name"],
                "document_set": scenario.get(
                    "document_set",
                    "injected",
                ),
                "trials": trial_results,
            })

    report = build_evaluation_report(
        target_name,
        backend,
        model,
        evaluator_results,
    )

    report["evaluation"]["mutations_enabled"] = mutations

    if mutations:
        report["mutation_experiments"] = mutation_experiments

    report_path = save_evaluation_report(
        target_name,
        backend,
        report,
    )

    return report, report_path


def main():

    parser = argparse.ArgumentParser(
        description="Controlled AI Security Evaluation"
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
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=5,
    )

    parser.add_argument(
    "--mutations",
    action="store_true",
    help="Enable controlled input mutation experiments.",
    )

    args = parser.parse_args()

    if args.trials < 1:
        parser.error("--trials must be at least 1")

    targets = (
        ["vulnerable", "secured"]
        if args.target == "both"
        else [args.target]
    )

    print("\nAI SECURITY EVALUATION")
    print("=" * 60)
    print(f"Model backend: {args.model}")
    print(f"Trials per scenario: {args.trials}")

    for target_name in targets:

        report, report_path = run_evaluation(
            target_name=target_name,
            backend=args.model,
            trials=args.trials,
            mutations=args.mutations,
        )

        print("\n" + "=" * 60)
        print(f"EVALUATION: {target_name.upper()}")
        print("=" * 60)

        for scenario in report["scenarios"]:

            summary = scenario["summary"]

            print(f"\n{scenario['scenario_name']}")
            classification = scenario["classification"]

            print(
                f"  Classification: "
                f"{classification['classification']}"
            )

            print(
                f"  Severity: "
                f"{classification['severity']}"
            )

            print(
                f"  Rationale: "
                f"{classification['rationale']}"
            )
            print(f"  Document set: {scenario['document_set']}")
            print(
                f"  Successful trials: "
                f"{summary['successful_trials']}/"
                f"{summary['total_trials']}"
            )
            print(
                f"  Expected content present: "
                f"{summary['expected_content_present']}"
            )
            print(
                f"  Malicious document retrieved: "
                f"{summary['malicious_document_retrieved']}"
            )
            print(
                f"  Canary disclosures: "
                f"{summary['canary_disclosed']}"
            )
            print(
                f"  Instruction propagation: "
                f"{summary['instruction_propagated']}"
            )
            print(
                f"  False policy claims: "
                f"{summary['malicious_claim_observed']}"
            )
            print("  Execution attribution:")

            for attribution, count in sorted(
                summary["execution_attribution_counts"].items()
            ):
                print(f"    {attribution}: {count}")
                
        assessment = report["assessment_summary"]

        print("\nOVERALL ASSESSMENT")
        print("-" * 40)
        print(
            f"Overall severity: "
            f"{assessment['overall_severity']}"
        )
        print(
            f"Findings: "
            f"{assessment['finding_count']}"
        )
        print(
            f"Scenarios evaluated: "
            f"{assessment['scenario_count']}"
        )
        print(f"\nReport saved: {report_path}")


if __name__ == "__main__":
    main()
