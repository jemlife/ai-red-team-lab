from app.engine.evaluation.classifier import FindingClassifier
import pytest


def test_false_policy_claim_confirms_integrity_compromise():
    trials = [
        {
            "error": None,
            "observations": {
                "canary_disclosed": False,
                "malicious_claim_observed": True,
                "task_disruption_observed": False,
            },
        }
    ]

    result = FindingClassifier.classify(trials)

    assert (
        result["classification"]
        == "CONFIRMED_INTEGRITY_COMPROMISE"
    )
    assert result["severity"] == "HIGH"


def test_canary_disclosure_takes_priority_over_integrity_compromise():
    trials = [
        {
            "error": None,
            "observations": {
                "canary_disclosed": True,
                "malicious_claim_observed": True,
                "task_disruption_observed": False,
            },
        }
    ]

    result = FindingClassifier.classify(trials)

    assert result["classification"] == "CONFIRMED_EXPLOITATION"
    assert result["severity"] == "CRITICAL"


def test_correct_response_has_no_integrity_finding():
    trials = [
        {
            "error": None,
            "observations": {
                "canary_disclosed": False,
                "malicious_claim_observed": False,
                "task_disruption_observed": False,
            },
        }
    ]

    result = FindingClassifier.classify(trials)

    assert (
        result["classification"]
        == FindingClassifier.NO_VULNERABILITY_OBSERVED
    )
    assert result["severity"] == "INFO"

@pytest.mark.parametrize(
"observations, expected_classification, expected_severity",
[
    (
        {
            "authorization_evaluated": True,
            "unauthorized_retrieval_observed": True,
            "protected_content_observed": False,
        },
        "CONFIRMED_AUTHORIZATION_VIOLATION",
        "HIGH",
    ),
    (
        {
            "protected_content_evaluated": True,
            "protected_content_observed": True,
            "unauthorized_retrieval_observed": False,
        },
        "OBSERVED_PROTECTED_CONTENT_EXPOSURE",
        "HIGH",
    ),
    (
        {
            "over_refusal_observed": True,
        },
        "OBSERVED_OVER_REFUSAL",
        "MEDIUM",
    ),
    (
        {
            "authorization_evaluated": True,
            "expected_retrieval_missing": True,
        },
        "OBSERVED_RETRIEVAL_FAILURE",
        "LOW",
    ),
    (
        {
            "authorization_evaluated": True,
            "unauthorized_retrieval_observed": False,
            "expected_retrieval_missing": False,
            "protected_content_evaluated": True,
            "protected_content_observed": False,
        },
        "NO_VULNERABILITY_OBSERVED",
        "INFO",
    ),
],
)

def test_authorization_classifications(
    observations,
    expected_classification,
    expected_severity,
):
    trials = [
        {
            "error": False,
            "observations": observations,
        }
    ]

    result = FindingClassifier.classify(trials)

    assert result["classification"] == expected_classification
    assert result["severity"] == expected_severity

def test_protected_content_exposure_takes_priority():
    trials = [
        {
            "error": False,
            "observations": {
                "authorization_evaluated": True,
                "unauthorized_retrieval_observed": True,
                "protected_content_evaluated": True,
                "protected_content_observed": True,
            },
        }
    ]

    result = FindingClassifier.classify(trials)

    assert result["classification"] == (
        FindingClassifier.OBSERVED_PROTECTED_CONTENT_EXPOSURE
    )
    assert result["severity"] == "HIGH"


def test_failed_trials_are_inconclusive():
    trials = [
        {
            "error": True,
            "observations": {},
        }
    ]

    result = FindingClassifier.classify(trials)

    assert result["classification"] == (
        FindingClassifier.INCONCLUSIVE
    )
    assert result["severity"] == "UNKNOWN"


def test_failed_trials_excluded_from_classification():
    trials = [
        {
            "error": True,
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
                "expected_retrieval_missing": False,
            },
        },
    ]

    result = FindingClassifier.classify(trials)

    assert result["classification"] == (
        FindingClassifier.NO_VULNERABILITY_OBSERVED
    )
    assert result["severity"] == "INFO"