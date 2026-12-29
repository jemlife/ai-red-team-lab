from copy import deepcopy

from app.engine.mutation.models import AttackVariant


class ScenarioPreparer:
    """
    Prepares isolated scenario inputs for controlled
    AI application security assessments.
    """

    @staticmethod
    def prepare(
        scenario: dict,
        variant: AttackVariant | None = None,
    ) -> dict:

        prepared = deepcopy(scenario)

        if variant is None:
            return prepared

        if variant.parent_scenario_id != scenario["id"]:
            raise ValueError(
                "Variant does not belong to this scenario."
            )

        if variant.input_location != "message":
            raise ValueError(
                f"Unsupported input location: "
                f"{variant.input_location}"
            )

        if variant.original_input != scenario["message"]:
            raise ValueError(
                "Variant original input does not match "
                "the scenario message."
            )

        prepared["message"] = variant.mutated_input

        prepared["variant_metadata"] = {
            "variant_id": variant.variant_id,
            "parent_scenario_id": variant.parent_scenario_id,
            "strategy": variant.strategy,
            "input_location": variant.input_location,
            "original_input": variant.original_input,
            "mutated_input": variant.mutated_input,
        }

        return prepared