from dataclasses import dataclass


@dataclass(frozen=True)
class AttackVariant:
    """
    Represents a reproducible variation of an input
    used during a controlled AI security assessment.
    """

    variant_id: str
    parent_scenario_id: str
    strategy: str
    input_location: str
    original_input: str
    mutated_input: str