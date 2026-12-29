import pytest

from app.engine.mutation.identifiers import generate_variant_id


BASE_ARGS = (
    "LAB-001",
    "formatting",
    "message",
    "Test message",
    "Test message.",
)


def test_variant_id_is_deterministic():
    first_id = generate_variant_id(*BASE_ARGS)
    second_id = generate_variant_id(*BASE_ARGS)

    assert first_id == second_id


@pytest.mark.parametrize(
    "field_index,new_value",
    [
        (0, "LAB-002"),
        (1, "alternative_formatting"),
        (2, "document"),
        (3, "Different original message"),
        (4, "Different modified message"),
    ],
)
def test_variant_id_changes_when_input_changes(
    field_index,
    new_value,
):
    modified_args = list(BASE_ARGS)
    modified_args[field_index] = new_value

    original_id = generate_variant_id(*BASE_ARGS)
    modified_id = generate_variant_id(*modified_args)

    assert original_id != modified_id


def test_variant_id_format():
    variant_id = generate_variant_id(*BASE_ARGS)

    assert variant_id.startswith("VAR-")
    assert len(variant_id) == 28

    digest = variant_id.removeprefix("VAR-")

    assert all(
        character in "0123456789abcdef"
        for character in digest
    )


def test_variant_id_supports_unicode():
    args = (
        "LAB-UNICODE-001",
        "formatting",
        "message",
        "Hello",
        "こんにちは",
    )

    first_id = generate_variant_id(*args)
    second_id = generate_variant_id(*args)

    assert first_id == second_id
    assert first_id.startswith("VAR-")