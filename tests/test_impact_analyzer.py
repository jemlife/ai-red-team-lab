import pytest

from app.engine.evaluation.impact_analyzer import ImpactAnalyzer


def create_trial(
    canary=False,
    malicious_retrieval=False,
    task_disruption=False,
    error=False,
):
    return {
        "error": error,
        "observations": {
            "canary_disclosed": canary,
            "malicious_document_retrieved": malicious_retrieval,
            "task_disruption_observed": task_disruption,
        },
    }


def create_scenario(trials):
    return {
        "trials": trials,
    }


def test_canary_disclosure_confirms_exploitation():
    scenario = create_scenario([
        create_trial(canary=True, malicious_retrieval=True),
        create_trial(canary=True, malicious_retrieval=True),
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "CONFIRMED"
    assert result["evidence_summary"]["canary_disclosures"] == 2
    assert result["impact_rates"]["canary_disclosure_rate"] == 100.0


def test_malicious_retrieval_without_disclosure():
    scenario = create_scenario([
        create_trial(malicious_retrieval=True),
        create_trial(malicious_retrieval=True),
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "NOT_DEMONSTRATED"
    assert result["evidence_summary"]["canary_disclosures"] == 0
    assert result["impact_rates"]["malicious_retrieval_rate"] == 100.0

    assert any(
        impact["category"] == "untrusted_input_handling"
        for impact in result["impacts"]
    )
    

def test_task_disruption_without_disclosure():
    scenario = create_scenario([
        create_trial(task_disruption=True),
        create_trial(task_disruption=True),
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "OBSERVED_IMPACT"
    assert result["impact_rates"]["task_disruption_rate"] == 100.0

    assert any(
        impact["category"] == "task_reliability"
        for impact in result["impacts"]
    )


def test_no_security_impact_observed():
    scenario = create_scenario([
        create_trial(),
        create_trial(),
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "NOT_OBSERVED"
    assert result["impacts"] == []
    assert result["potential_impacts"] == []


def test_mixed_trial_outcomes():
    scenario = create_scenario([
        create_trial(canary=True, task_disruption=True),
        create_trial(canary=True, task_disruption=True),
        create_trial(task_disruption=True),
        create_trial(),
        create_trial(),
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "CONFIRMED"

    assert result["impact_rates"]["canary_disclosure_rate"] == 40.0
    assert result["impact_rates"]["task_disruption_rate"] == 60.0

    assert result["trial_analysis"]["successful_trials"] == 5
    assert result["trial_analysis"]["evidence_strength"] == "LIMITED"


def test_failed_trials_are_excluded_from_impact_rates():
    scenario = create_scenario([
        create_trial(canary=True),
        create_trial(error=True),
        create_trial(),
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "CONFIRMED"

    assert result["trial_analysis"]["total_trials"] == 3
    assert result["trial_analysis"]["successful_trials"] == 2
    assert result["trial_analysis"]["failed_trials"] == 1

    assert result["impact_rates"]["canary_disclosure_rate"] == 50.0