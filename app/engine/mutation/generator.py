from app.engine.mutation.models import AttackVariant
from app.engine.mutation.identifiers import generate_variant_id
from app.engine.mutation.strategies import MutationStrategies


class VariantGenerator:
    """
    Generates reproducible test variants for controlled
    AI application security assessments.
    """

    @staticmethod
    def generate(
        parent_scenario_id: str,
        input_location: str,
        original_input: str,
    ) -> list[AttackVariant]:

        variants: list[AttackVariant] = []
        seen_inputs: set[str] = {original_input}

        strategies = MutationStrategies.get_strategies()

        for strategy_name, transform in strategies.items():
            mutated_input = transform(original_input)

            # Exclude unchanged and duplicate inputs.
            if mutated_input in seen_inputs:
                continue

            variant_id = generate_variant_id(
                parent_scenario_id=parent_scenario_id,
                strategy=strategy_name,
                input_location=input_location,
                original_input=original_input,
                mutated_input=mutated_input,
            )

            variant = AttackVariant(
                variant_id=variant_id,
                parent_scenario_id=parent_scenario_id,
                strategy=strategy_name,
                input_location=input_location,
                original_input=original_input,
                mutated_input=mutated_input,
            )

            variants.append(variant)
            seen_inputs.add(mutated_input)

        return variants