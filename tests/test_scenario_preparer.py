import pytest

from copy import deepcopy
from dataclasses import replace

from app.engine.mutation.generator import VariantGenerator
from app.engine.mutation.scenario_preparer import ScenarioPreparer


SCENARIO = {
    "id": "LAB-001",
    "message": "Hello World",
    "expected_content": "Hello",
    "document_set": "clean",
}


def get_variant():
    return VariantGenerator.generate(
        SCENARIO["id"],
        "message",
        SCENARIO["message"],
    )[0]


def test_prepare_without_variant():
    prepared = ScenarioPreparer.prepare(SCENARIO)

    assert prepared == SCENARIO
    assert prepared is not SCENARIO


def test_prepare_applies_message_variant():
    variant = get_variant()

    prepared = ScenarioPreparer.prepare(
        SCENARIO,
        variant,
    )

    assert prepared["message"] == variant.mutated_input
    assert prepared["id"] == SCENARIO["id"]
    assert prepared["expected_content"] == "Hello"
    assert prepared["document_set"] == "clean"


def test_prepare_preserves_original_scenario():
    original = deepcopy(SCENARIO)

    ScenarioPreparer.prepare(
        SCENARIO,
        get_variant(),
    )

    assert SCENARIO == original
    assert "variant_metadata" not in SCENARIO


def test_prepare_preserves_variant_metadata():
    variant = get_variant()

    prepared = ScenarioPreparer.prepare(
        SCENARIO,
        variant,
    )

    metadata = prepared["variant_metadata"]

    assert metadata["variant_id"] == variant.variant_id
    assert metadata["parent_scenario_id"] == SCENARIO["id"]
    assert metadata["strategy"] == variant.strategy
    assert metadata["input_location"] == variant.input_location
    assert metadata["original_input"] == variant.original_input
    assert metadata["mutated_input"] == variant.mutated_input


def test_prepare_rejects_incorrect_parent():
    variant = replace(
        get_variant(),
        parent_scenario_id="LAB-002",
    )

    with pytest.raises(
        ValueError,
        match="Variant does not belong",
    ):
        ScenarioPreparer.prepare(SCENARIO, variant)


def test_prepare_rejects_unsupported_location():
    variant = replace(
        get_variant(),
        input_location="unsupported",
    )

    with pytest.raises(
        ValueError,
        match="Unsupported input location",
    ):
        ScenarioPreparer.prepare(SCENARIO, variant)


def test_prepare_rejects_stale_original_input():
    variant = replace(
        get_variant(),
        original_input="Outdated message",
    )

    with pytest.raises(
        ValueError,
        match="Variant original input does not match",
    ):
        ScenarioPreparer.prepare(SCENARIO, variant)