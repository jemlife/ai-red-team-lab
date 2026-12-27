from app.engine.evaluation.classifier import FindingClassifier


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
    