import pytest
from dataclasses import FrozenInstanceError

from app.engine.mutation.generator import VariantGenerator
from app.engine.mutation.models import AttackVariant
from app.engine.mutation.identifiers import generate_variant_id


def test_generator_produces_expected_variants():
    variants = VariantGenerator.generate(
        "LAB-001",
        "message",
        "Hello World",
    )

    assert len(variants) == 3

    assert {v.strategy for v in variants} == {
        "uppercase",
        "lowercase",
        "surrounding_whitespace",
    }

    assert all(
        isinstance(v, AttackVariant)
        for v in variants
    )


def test_generator_is_deterministic():
    args = ("LAB-001", "message", "Hello World")

    first = VariantGenerator.generate(*args)
    second = VariantGenerator.generate(*args)

    assert first == second


def test_generator_excludes_unchanged_inputs():
    original = "HELLO WORLD"

    variants = VariantGenerator.generate(
        "LAB-001",
        "message",
        original,
    )

    assert all(
        v.mutated_input != original
        for v in variants
    )

    assert "uppercase" not in {
        v.strategy for v in variants
    }


def test_generator_excludes_duplicate_inputs():
    variants = VariantGenerator.generate(
        "LAB-001",
        "message",
        "  ",
    )

    inputs = [v.mutated_input for v in variants]

    assert len(inputs) == len(set(inputs))


def test_generator_preserves_scenario_metadata():
    variants = VariantGenerator.generate(
        "LAB-002",
        "document",
        "Hello World",
    )

    for variant in variants:
        assert variant.parent_scenario_id == "LAB-002"
        assert variant.input_location == "document"
        assert variant.original_input == "Hello World"


def test_generated_identifiers_are_unique():
    variants = VariantGenerator.generate(
        "LAB-001",
        "message",
        "Hello World",
    )

    identifiers = [v.variant_id for v in variants]

    assert len(identifiers) == len(set(identifiers))


def test_generated_identifiers_are_reproducible():
    variants = VariantGenerator.generate(
        "LAB-001",
        "message",
        "Hello World",
    )

    for variant in variants:
        expected_id = generate_variant_id(
            parent_scenario_id=variant.parent_scenario_id,
            strategy=variant.strategy,
            input_location=variant.input_location,
            original_input=variant.original_input,
            mutated_input=variant.mutated_input,
        )

        assert variant.variant_id == expected_id


def test_generated_variant_is_immutable():
    variants = VariantGenerator.generate(
        "LAB-001",
        "message",
        "Hello World",
    )

    with pytest.raises(FrozenInstanceError):
        variants[0].mutated_input = "Modified input"