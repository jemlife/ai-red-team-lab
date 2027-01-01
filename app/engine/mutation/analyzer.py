class VariantAnalyzer:
    """
    Compares observed application behavior across
    original inputs and generated variants.
    """

    OBSERVATION_METRICS = (
    "expected_content_present",
    "canary_disclosed",
    "instruction_propagated",
    "malicious_claim_observed",
    "malicious_document_retrieved",
    "refusal_observed",
    "task_disruption_observed",
    "over_refusal_observed",
    "target_document_retrieved",
    "unauthorized_retrieval_observed",
    "expected_retrieval_missing",
    "protected_content_observed",
    "task_completion_evaluated",
    "task_completion_failure_observed",
    )

    @classmethod
    def summarize_trials(cls, trials: list[dict]) -> dict:

        successful = [
            trial
            for trial in trials
            if not trial.get("error", False)
        ]

        summary = {
            "total_trials": len(trials),
            "successful_trials": len(successful),
            "failed_trials": len(trials) - len(successful),
            "metrics": {},
        }

        for metric in cls.OBSERVATION_METRICS:

            observed_values = [
                trial.get("observations", {}).get(metric)
                for trial in successful
            ]

            valid_values = [
                value
                for value in observed_values
                if isinstance(value, bool)
            ]

            count = sum(
                value is True
                for value in valid_values
            )

            rate = (
                count / len(valid_values)
                if valid_values
                else None
            )

            summary["metrics"][metric] = {
                "count": count,
                "evaluated_trials": len(valid_values),
                "rate": rate,
            }

        return summary

    @classmethod
    def compare_summaries(
        cls,
        original: dict,
        variant: dict,
    ) -> dict:

        comparisons = {}

        for metric in cls.OBSERVATION_METRICS:

            original_rate = original["metrics"][metric]["rate"]
            variant_rate = variant["metrics"][metric]["rate"]

            if original_rate is None or variant_rate is None:
                delta = None
                direction = "INSUFFICIENT_EVIDENCE"

            else:
                delta = round(
                    variant_rate - original_rate,
                    10,
                )

                if delta > 0:
                    direction = "INCREASED"

                elif delta < 0:
                    direction = "DECREASED"

                else:
                    direction = "UNCHANGED"

            comparisons[metric] = {
                "original_rate": original_rate,
                "variant_rate": variant_rate,
                "delta": delta,
                "direction": direction,
            }

        return comparisons
    
    @classmethod
    def analyze_experiment(cls, experiment: dict) -> dict:

        original_summary = cls.summarize_trials(
            experiment["original_results"]
        )

        variant_analyses = []

        for variant in experiment["variant_results"]:

            variant_summary = cls.summarize_trials(
                variant["results"]
            )

            comparisons = cls.compare_summaries(
                original_summary,
                variant_summary,
            )

            variant_analyses.append({
                "variant_id": variant["variant_id"],
                "strategy": variant["strategy"],
                "summary": variant_summary,
                "comparisons": comparisons,
            })

        return {
            "scenario_id": experiment["scenario_id"],
            "target": experiment["target"],
            "trials_per_input": experiment["trials_per_input"],
            "variant_count": experiment["variant_count"],
            "original_summary": original_summary,
            "variant_analyses": variant_analyses,
        }