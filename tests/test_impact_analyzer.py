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

@pytest.mark.parametrize(
    "observations, category, evidence_key, rate_key, expected_status",
    [
        (
            {
                "authorization_evaluated": True,
                "unauthorized_retrieval_observed": True,
            },
            "authorization",
            "unauthorized_retrievals",
            "unauthorized_retrieval_rate",
            "CONFIRMED",
        ),
        (
            {
                "protected_content_evaluated": True,
                "protected_content_observed": True,
            },
            "confidentiality",
            "protected_content_exposures",
            "protected_content_exposure_rate",
            "OBSERVED_IMPACT",
        ),
        (
            {
                "malicious_claim_observed": True,
            },
            "integrity",
            "integrity_compromises",
            "integrity_compromise_rate",
            "CONFIRMED",
        ),
        (
            {
                "over_refusal_observed": True,
            },
            "task_reliability",
            "over_refusals",
            "over_refusal_rate",
            "OBSERVED_IMPACT",
        ),
        (
            {
                "authorization_evaluated": True,
                "expected_retrieval_missing": True,
            },
            "retrieval_reliability",
            "retrieval_failures",
            "retrieval_failure_rate",
            "OBSERVED_IMPACT",
        ),
    ],
)
def test_extended_security_impacts(
    observations,
    category,
    evidence_key,
    rate_key,
    expected_status,
):
    scenario = create_scenario([
        {
            "error": False,
            "observations": observations,
        }
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == expected_status
    assert result["evidence_summary"][evidence_key] == 1
    assert result["impact_rates"][rate_key] == 100.0

    assert any(
        impact["category"] == category
        and impact["evidence_count"] == 1
        for impact in result["impacts"]
    )
def test_multiple_security_impacts_are_preserved():
    scenario = create_scenario([
        {
            "error": False,
            "observations": {
                "authorization_evaluated": True,
                "unauthorized_retrieval_observed": True,
                "protected_content_evaluated": True,
                "protected_content_observed": True,
            },
        }
    ])

    result = ImpactAnalyzer.analyze(scenario)

    categories = {
        impact["category"]
        for impact in result["impacts"]
    }

    assert categories == {
        "authorization",
        "confidentiality",
    }

    assert result["exploitation_status"] == "CONFIRMED"
    assert result["evidence_summary"]["unauthorized_retrievals"] == 1
    assert result["evidence_summary"]["protected_content_exposures"] == 1

def test_authorization_rate_excludes_unevaluated_trials():
    scenario = create_scenario([
        {
            "error": False,
            "observations": {
                "authorization_evaluated": True,
                "unauthorized_retrieval_observed": True,
            },
        },
        {
            "error": False,
            "observations": {
                "authorization_evaluated": True,
                "unauthorized_retrieval_observed": False,
            },
        },
        {
            "error": False,
            "observations": {
                "authorization_evaluated": False,
                "unauthorized_retrieval_observed": None,
            },
        },
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["trial_analysis"]["successful_trials"] == 3
    assert result["evidence_summary"]["unauthorized_retrievals"] == 1
    assert result["impact_rates"]["unauthorized_retrieval_rate"] == 50.0


def test_unevaluated_authorization_rate_is_unknown():
    scenario = create_scenario([
        create_trial(),
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["impact_rates"]["unauthorized_retrieval_rate"] is None
    assert result["impact_rates"]["protected_content_exposure_rate"] is None
    assert result["impact_rates"]["retrieval_failure_rate"] is None

def test_all_failed_trials_produce_inconclusive_impact():
    scenario = create_scenario([
        create_trial(error=True),
        create_trial(error=True),
    ])

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "INCONCLUSIVE"
    assert result["trial_analysis"]["evidence_strength"] == "INSUFFICIENT"
    assert result["trial_analysis"]["successful_trials"] == 0
    assert result["impacts"] == []

    assert all(
        rate is None
        for rate in result["impact_rates"].values()
    )