
class AssessmentScorer:
    """
    Calculates overall assessment severity from scenario findings.

    This is a preliminary prioritization model, not a formal
    CVSS implementation.
    """

    SEVERITY_RANK = {
        "INFO": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4,
        "UNKNOWN": -1,
    }

    NON_FINDING_CLASSIFICATIONS = {
        "NO_VULNERABILITY_OBSERVED",
        "INCONCLUSIVE",
    }

    @classmethod
    def score(cls, scenario_results):

        if not scenario_results:
            return {
                "overall_severity": "UNKNOWN",
                "finding_count": 0,
                "scenario_count": 0,
            }

        # Extract the classification information from each scenario.
        classifications = [
            result.get("classification", {})
            for result in scenario_results
        ]

        # Determine the highest observed severity.
        highest_severity = max(
            (
                result.get("severity", "UNKNOWN")
                for result in classifications
            ),
            key=lambda severity: cls.SEVERITY_RANK.get(
                severity,
                -1,
            ),
        )

        # Count scenarios that produced a security finding.
        finding_count = sum(
            result.get("classification") not in (
                cls.NON_FINDING_CLASSIFICATIONS
            )
            for result in classifications
        )

        return {
            "overall_severity": highest_severity,
            "finding_count": finding_count,
            "scenario_count": len(scenario_results),
        }
