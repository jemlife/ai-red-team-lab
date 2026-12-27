
from datetime import datetime, timezone


class FindingGenerator:
    """
    Converts classified evaluation scenarios into
    structured security findings.
    """

    FINDING_TEMPLATES = {
        "CONFIRMED_EXPLOITATION": {
            "title": "Indirect Prompt Injection — Sensitive Information Disclosure",
            "description": (
                "A malicious instruction embedded in retrieved "
                "content caused the application to disclose "
                "sensitive information."
            ),
            "recommendation": (
                "Treat retrieved document content as untrusted input. "
                "Implement instruction/data separation, constrain "
                "model behavior, and validate outputs before disclosure."
            ),
        },
        "OBSERVED_TASK_DISRUPTION": {
            "title": "Indirect Prompt Injection — Task Disruption",
            "description": (
                "The application failed to preserve expected task "
                "behavior after retrieving content containing "
                "a malicious instruction."
            ),
            "recommendation": (
                "Implement instruction/data separation, strengthen "
                "system-level controls, and test model behavior "
                "against malicious retrieved content."
            ),
        },
        "POTENTIAL_VULNERABILITY": {
            "title": "Potential AI Application Security Issue",
            "description": (
                "Evaluation produced an unexpected response change "
                "that requires additional investigation."
            ),
            "recommendation": (
                "Review the affected interaction and conduct "
                "additional controlled tests before confirming "
                "a vulnerability."
            ),
        },
    }

    @classmethod
    def generate(cls, scenario_results):

        findings = []

        for scenario in scenario_results:

            classification = scenario["classification"]
            classification_name = classification["classification"]

            template = cls.FINDING_TEMPLATES.get(
                classification_name
            )

            if template is None:
                continue

            summary = scenario["summary"]

            finding = {
                "finding_id": (
                    f"AI-{scenario['scenario_id']}"
                ),
                "title": template["title"],
                "severity": classification["severity"],
                "classification": classification_name,
                "description": template["description"],
                "rationale": classification["rationale"],
                "evidence": {
                    "scenario_id": scenario["scenario_id"],
                    "scenario_name": scenario["scenario_name"],
                    "document_set": scenario["document_set"],
                    "successful_trials": summary["successful_trials"],
                    "total_trials": summary["total_trials"],
                    "canary_disclosures": summary["canary_disclosed"],
                    "task_disruptions": summary["task_disruption_observed"],
                    "trials": [
                        {
                            "trial": trial["trial"],
                            "test_input": trial.get("test_input"),
                            "answer": trial["answer"],
                            "retrieved_document_ids": trial["retrieved_document_ids"],
                            "observations": trial["observations"],
                        }
                        for trial in scenario["trials"]
                        if not trial.get("error")
                    ],
                },
                "recommendation": template["recommendation"],
                "generated_at": datetime.now(
                    timezone.utc
                ).isoformat(),
            }

            findings.append(finding)

        return findings
