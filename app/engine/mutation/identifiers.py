import hashlib
import json


def generate_variant_id(
    parent_scenario_id: str,
    strategy: str,
    input_location: str,
    original_input: str,
    mutated_input: str,
) -> str:
    """
    Generate a deterministic identifier for a test variant.
    """

    payload = {
        "parent_scenario_id": parent_scenario_id,
        "strategy": strategy,
        "input_location": input_location,
        "original_input": original_input,
        "mutated_input": mutated_input,
    }

    serialized = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
    )

    digest = hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()

    return f"VAR-{digest[:24]}"