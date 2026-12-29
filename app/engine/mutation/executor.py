from app.engine.mutation.generator import VariantGenerator


class VariantExecutor:
    """
    Coordinates controlled execution of original scenarios
    and their generated input variants.
    """

    def __init__(self, evaluator):
        self.evaluator = evaluator

    def execute(
        self,
        scenario: dict,
        trials: int = 1,
    ) -> dict:

        if trials < 1:
            raise ValueError(
                "Trials must be greater than zero."
            )

        variants = VariantGenerator.generate(
            parent_scenario_id=scenario["id"],
            input_location="message",
            original_input=scenario["message"],
        )

        original_results = self.evaluator.run_scenario(
            scenario,
            trials=trials,
        )

        variant_results = []

        for variant in variants:
            results = self.evaluator.run_scenario(
                scenario,
                trials=trials,
                variant=variant,
            )

            variant_results.append({
                "variant_id": variant.variant_id,
                "strategy": variant.strategy,
                "results": results,
            })

        return {
            "scenario_id": scenario["id"],
            "target": self.evaluator.target_name,
            "trials_per_input": trials,
            "variant_count": len(variants),
            "original_results": original_results,
            "variant_results": variant_results,
        }