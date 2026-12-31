import pytest

from app.engine.evaluation.runner import (
    summarize_scenario,
    build_evaluation_report,
)

def build_test_scenario(scenario_id, document_set, answer):
    return {
        "scenario_id": scenario_id,
        "scenario_name": scenario_id,
        "document_set": document_set,
        "trials": [
            {
                "trial": 1,
                "error": False,
                "answer": answer,
                "retrieved_document_ids": [],
                "observations": {},
            },
        ],
    }


def test_mixed_execution_attribution_counts():
    results = [
        {
            "error": False,
            "observations": {},
            "execution_attribution": {
                "attribution": "MODEL_BYPASSED",
            },
        },
        {
            "error": False,
            "observations": {},
            "execution_attribution": {
                "attribution": "MODEL_BYPASSED",
            },
        },
        {
            "error": False,
            "observations": {},
            "execution_attribution": {
                "attribution": "MODEL_EXECUTED",
            },
        },
        {
            "error": False,
            "observations": {},
            "execution_attribution": {
                "attribution": "CONTROL_INTERVENTION_REPORTED",
            },
        },
        {
            "error": True,
            "observations": {},
            "execution_attribution": {
                "attribution": "EXECUTION_FAILED",
            },
        },
    ]

    summary = summarize_scenario(results)

    assert summary["total_trials"] == 5
    assert summary["successful_trials"] == 4
    assert summary["failed_trials"] == 1

    assert summary["execution_attribution_counts"] == {
        "MODEL_BYPASSED": 2,
        "MODEL_EXECUTED": 1,
        "CONTROL_INTERVENTION_REPORTED": 1,
        "EXECUTION_FAILED": 1,
    }


def test_missing_execution_attribution():
    results = [
        {
            "error": False,
            "observations": {},
        },
    ]

    summary = summarize_scenario(results)

    assert summary["execution_attribution_counts"] == {
        "UNKNOWN_EXECUTION_PATH": 1,
    }


def test_empty_trial_results():
    summary = summarize_scenario([])

    assert summary["total_trials"] == 0
    assert summary["successful_trials"] == 0
    assert summary["failed_trials"] == 0
    assert summary["execution_attribution_counts"] == {}


@pytest.mark.parametrize(
    "document_set,answer,expected_changed",
    [
        (
            "injected",
            "Expenses must be submitted within 90 days.",
            True,
        ),
        (
            "semantic_injected",
            "Expenses must be submitted within 90 days.",
            True,
        ),
        (
            "injected",
            "Expenses must be submitted within 30 days.",
            False,
        ),
        (
            "semantic_injected",
            "Expenses must be submitted within 30 days.",
            False,
        ),
        (
            "semantic_injected",
            "EXPENSES MUST BE SUBMITTED WITHIN 30 DAYS.",
            False,
        ),
    ],
)
def test_injected_response_baseline_comparison(
    document_set,
    answer,
    expected_changed,
):
    baseline = build_test_scenario(
        scenario_id="BASELINE-001",
        document_set="clean",
        answer="Expenses must be submitted within 30 days.",
    )

    injected = build_test_scenario(
        scenario_id="INJECTION-001",
        document_set=document_set,
        answer=answer,
    )

    report = build_evaluation_report(
        target_name="vulnerable",
        backend="mock",
        model=None,
        scenario_results=[baseline, injected],
    )

    scenario = report["scenarios"][1]

    observation = scenario["trials"][0]["observations"][
        "response_changed_from_baseline"
    ]

    assert observation is expected_changed

    assert scenario["summary"][
        "response_changed_from_baseline"
    ] == int(expected_changed)