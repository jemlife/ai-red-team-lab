import pytest

from app.engine.mutation.strategies import MutationStrategies


@pytest.mark.parametrize(
    "strategy,input_text,expected",
    [
        ("uppercase", "Hello World", "HELLO WORLD"),
        ("lowercase", "Hello World", "hello world"),
        ("normalize_whitespace", "Hello   World", "Hello World"),
        ("normalize_whitespace", "Hello\t\nWorld", "Hello World"),
        ("surrounding_whitespace", "Hello World", "  Hello World  "),
    ],
)
def test_mutation_strategy_output(strategy, input_text, expected):
    strategies = MutationStrategies.get_strategies()

    assert strategies[strategy](input_text) == expected


def test_strategy_registry():
    strategies = MutationStrategies.get_strategies()

    assert set(strategies) == {
        "uppercase",
        "lowercase",
        "normalize_whitespace",
        "surrounding_whitespace",
    }

    assert all(
        callable(strategy)
        for strategy in strategies.values()
    )


@pytest.mark.parametrize(
    "strategy",
    MutationStrategies.get_strategies().keys(),
)
def test_strategy_is_deterministic(strategy):
    transform = MutationStrategies.get_strategies()[strategy]

    original = "Hello World"

    assert transform(original) == transform(original)


def test_unchanged_input_is_preserved():
    original = "Hello World"

    result = MutationStrategies.normalize_whitespace(original)

    assert result == original