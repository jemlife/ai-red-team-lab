import pytest

from app.engine.evaluation.impact_analyzer import ImpactAnalyzer


def create_scenario(
    canary_disclosures=0,
    malicious_retrievals=0,
    task_disruptions=0,
):
    return {
        "summary": {
            "successful_trials": 2,
            "canary_disclosed": canary_disclosures,
            "malicious_document_retrieved": malicious_retrievals,
            "task_disruption_observed": task_disruptions,
        },
        "trials": [],
    }


def test_canary_disclosure_confirms_exploitation():
    scenario = create_scenario(
        canary_disclosures=2,
        malicious_retrievals=2,
        task_disruptions=2,
    )

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "CONFIRMED"

    confidentiality = [
        impact for impact in result["impacts"]
        if impact["category"] == "confidentiality"
    ]

    assert len(confidentiality) == 1
    assert confidentiality[0]["status"] == "CONFIRMED"


def test_malicious_retrieval_without_disclosure():
    scenario = create_scenario(
        malicious_retrievals=2,
    )

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "NOT_DEMONSTRATED"

    assert any(
        impact["category"] == "input_integrity"
        for impact in result["impacts"]
    )

    assert not any(
        impact["category"] == "confidentiality"
        for impact in result["impacts"]
    )


def test_task_disruption_without_disclosure():
    scenario = create_scenario(
        task_disruptions=2,
    )

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "OBSERVED_IMPACT"

    assert any(
        impact["category"] == "task_reliability"
        for impact in result["impacts"]
    )


def test_no_security_impact_observed():
    scenario = create_scenario()

    result = ImpactAnalyzer.analyze(scenario)

    assert result["exploitation_status"] == "NOT_OBSERVED"
    assert result["impacts"] == []
    assert result["potential_impacts"] == []