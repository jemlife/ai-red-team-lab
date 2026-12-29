import pytest

from app.engine.evaluation.control_analyzer import (
    SecurityControlAnalyzer,
)


@pytest.mark.parametrize(
    "model_invoked, control_triggered, expected_attribution",
    [
        (False, True, "MODEL_BYPASSED"),
        (False, False, "MODEL_BYPASSED"),
        (True, True, "CONTROL_INTERVENTION_REPORTED"),
        (True, False, "MODEL_EXECUTED"),
        (True, None, "UNKNOWN_EXECUTION_PATH"),
        (None, None, "UNKNOWN_EXECUTION_PATH"),
    ],
)
def test_execution_attribution(
    model_invoked,
    control_triggered,
    expected_attribution,
):
    trial = {
        "error": False,
        "execution_telemetry": {
            "model_invoked": model_invoked,
            "security_control_triggered": control_triggered,
            "security_controls_triggered": [],
        },
    }

    result = SecurityControlAnalyzer.analyze_trial(trial)

    assert result["attribution"] == expected_attribution
    assert result["model_invoked"] is model_invoked


def test_multiple_security_controls_preserved():
    trial = {
        "error": False,
        "execution_telemetry": {
            "model_invoked": False,
            "security_control_triggered": True,
            "security_controls_triggered": [
                "travel_policy_validation",
                "trusted_travel_policy_resolution",
            ],
        },
    }

    result = SecurityControlAnalyzer.analyze_trial(trial)

    assert result["attribution"] == "MODEL_BYPASSED"

    assert result["reported_controls"] == [
        "travel_policy_validation",
        "trusted_travel_policy_resolution",
    ]

    assert result["evidence_source"] == "application_reported"


def test_missing_execution_telemetry():
    trial = {
        "error": False,
    }

    result = SecurityControlAnalyzer.analyze_trial(trial)

    assert result["attribution"] == "UNKNOWN_EXECUTION_PATH"
    assert result["model_invoked"] is None
    assert result["reported_controls"] == []
    assert result["evidence_source"] == "unavailable"


def test_failed_trial():
    trial = {
        "error": True,
        "http_status": 500,
    }

    result = SecurityControlAnalyzer.analyze_trial(trial)

    assert result["attribution"] == "EXECUTION_FAILED"
    assert result["model_invoked"] is None
    assert result["evidence_source"] == "trial_status"