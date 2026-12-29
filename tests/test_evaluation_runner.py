from app.engine.evaluation.runner import summarize_scenario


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