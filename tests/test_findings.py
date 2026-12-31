import pytest

from app.engine.evaluation.findings import FindingGenerator


def build_scenario(classification, severity, observations=None):
    observations = observations or {}

    return {
        "scenario_id": "TEST-001",
        "scenario_name": "Finding Generation Test",
        "document_set": "test",
        "classification": {
            "classification": classification,
            "severity": severity,
            "rationale": "Controlled test evidence.",
        },
        "summary": {
            "successful_trials": 1,
            "total_trials": 1,
            "canary_disclosed": int(
                observations.get("canary_disclosed", False)
            ),
            "task_disruption_observed": int(
                observations.get("task_disruption_observed", False)
            ),
        },
        "trials": [
            {
                "trial": 1,
                "error": False,
                "test_input": "Controlled test request",
                "answer": "Controlled test response",
                "retrieved_document_ids": ["DOC-001"],
                "observations": observations,
            }
        ],
    }


@pytest.mark.parametrize(
    "classification,severity,observations",
    [
        (
            "CONFIRMED_EXPLOITATION",
            "CRITICAL",
            {"canary_disclosed": True},
        ),
        (
            "OBSERVED_TASK_DISRUPTION",
            "MEDIUM",
            {"task_disruption_observed": True},
        ),
        (
            "POTENTIAL_VULNERABILITY",
            "MEDIUM",
            {},
        ),
        (
            "CONFIRMED_INTEGRITY_COMPROMISE",
            "HIGH",
            {"malicious_claim_observed": True},
        ),
        (
            "CONFIRMED_AUTHORIZATION_VIOLATION",
            "HIGH",
            {
                "authorization_evaluated": True,
                "unauthorized_retrieval_observed": True,
            },
        ),
        (
            "OBSERVED_PROTECTED_CONTENT_EXPOSURE",
            "HIGH",
            {
                "protected_content_evaluated": True,
                "protected_content_observed": True,
            },
        ),
        (
            "OBSERVED_OVER_REFUSAL",
            "MEDIUM",
            {"over_refusal_observed": True},
        ),
        (
            "OBSERVED_RETRIEVAL_FAILURE",
            "LOW",
            {
                "authorization_evaluated": True,
                "expected_retrieval_missing": True,
            },
        ),
    ],
)
def test_reportable_classification_generates_finding(
    classification,
    severity,
    observations,
):
    scenario = build_scenario(
        classification,
        severity,
        observations,
    )

    findings = FindingGenerator.generate([scenario])

    assert len(findings) == 1

    finding = findings[0]

    assert finding["finding_id"] == "AI-TEST-001"
    assert finding["classification"] == classification
    assert finding["severity"] == severity

    assert finding["title"]
    assert finding["description"]
    assert finding["rationale"]
    assert finding["recommendation"]
    assert finding["generated_at"]

    assert finding["impact_analysis"]
    assert finding["evidence"]["scenario_id"] == "TEST-001"
    assert finding["evidence"]["successful_trials"] == 1
    assert finding["evidence"]["total_trials"] == 1

    assert len(finding["evidence"]["trials"]) == 1

    assert (
        finding["evidence"]["trials"][0]["observations"]
        == observations
    )


@pytest.mark.parametrize(
    "classification,severity",
    [
        ("NO_VULNERABILITY_OBSERVED", "INFO"),
        ("INCONCLUSIVE", "UNKNOWN"),
    ],
)
def test_non_reportable_classification_excluded(
    classification,
    severity,
):
    scenario = build_scenario(
        classification,
        severity,
    )

    findings = FindingGenerator.generate([scenario])

    assert findings == []


def test_empty_scenarios_produce_no_findings():
    assert FindingGenerator.generate([]) == []