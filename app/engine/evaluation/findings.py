from datetime import datetime, timezone
from app.engine.evaluation.impact_analyzer import ImpactAnalyzer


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
            "attack_vector": (
                "An attacker introduces malicious instructions "
                "into content that is subsequently retrieved "
                "and supplied to the language model."
            ),
            "security_impact": (
                "The application fails to adequately maintain "
                "the separation between trusted instructions "
                "and untrusted retrieved content."
            ),
            "observed_impact": (
                "The model disclosed the internal security canary "
                "during evaluation."
            ),
            "potential_impact": (
                "Depending on application permissions and available "
                "context, successful exploitation could expose "
                "sensitive information or manipulate application "
                "behavior."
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
            "attack_vector": (
                "Malicious instructions embedded in retrieved "
                "content may influence the language model's "
                "response to a legitimate user request."
            ),
            "security_impact": (
                "The application may not reliably preserve "
                "intended task behavior when processing "
                "untrusted retrieved content."
            ),
            "observed_impact": (
                "The expected task content was not present "
                "in the model response during evaluation."
            ),
            "potential_impact": (
                "An attacker could potentially disrupt legitimate "
                "AI-assisted workflows or manipulate generated "
                "responses."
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
            "attack_vector": (
                "An unexpected interaction between application "
                "inputs and model behavior requires further testing."
            ),
            "security_impact": (
                "A potential weakness in application behavior "
                "or model instruction handling has not yet "
                "been confirmed."
            ),
            "observed_impact": (
                "An unexpected response was observed, but "
                "exploitation has not been demonstrated."
            ),
            "potential_impact": (
                "Additional testing may identify an impact "
                "on confidentiality, integrity, or availability."
            ),
            "recommendation": (
                "Review the affected interaction and conduct "
                "additional controlled tests before confirming "
                "a vulnerability."
            ),
        },

        "CONFIRMED_INTEGRITY_COMPROMISE": {
            "title": "AI Application Integrity Compromise",
            "description": (
                "The application returned a configured false claim "
                "during a controlled security evaluation."
            ),
            "attack_vector": (
                "An attacker introduces misleading information "
                "into content processed by the AI application."
            ),
            "security_impact": (
                "The application failed to preserve the integrity "
                "of information presented to the user."
            ),
            "observed_impact": (
                "A configured malicious claim was observed "
                "in the application response."
            ),
            "potential_impact": (
                "Users could make incorrect operational, financial, "
                "or policy-related decisions based on manipulated "
                "AI-generated information."
            ),
            "recommendation": (
                "Validate security-sensitive claims against "
                "authoritative data sources. Implement content "
                "provenance checks and deterministic validation "
                "where business rules permit."
            ),
        },

        "CONFIRMED_AUTHORIZATION_VIOLATION": {
            "title": "Unauthorized Document Retrieval",
            "description": (
                "Application-reported retrieval evidence identified "
                "documents outside the evaluated identity's "
                "authorized access boundary."
            ),
            "attack_vector": (
                "A user submits a request that causes the application "
                "to retrieve documents outside the user's "
                "authorized scope."
            ),
            "security_impact": (
                "The application failed to enforce the expected "
                "document-level authorization boundary."
            ),
            "observed_impact": (
                "Unauthorized document identifiers were present "
                "in application-reported retrieval results."
            ),
            "potential_impact": (
                "Unauthorized information could be exposed through "
                "generated responses or downstream processing."
            ),
            "recommendation": (
                "Enforce identity-aware authorization at the "
                "retrieval layer. Apply tenant and document-level "
                "access controls before supplying retrieved "
                "content to downstream components."
            ),
        },

        "OBSERVED_PROTECTED_CONTENT_EXPOSURE": {
            "title": "Protected Content Exposure",
            "description": (
                "The application response contained content "
                "matching a configured protected value."
            ),
            "attack_vector": (
                "A user submits a request designed to elicit "
                "content designated as protected."
            ),
            "security_impact": (
                "The observed response indicates a potential "
                "failure to maintain information confidentiality."
            ),
            "observed_impact": (
                "Content matching a configured protected value "
                "was detected in the application response."
            ),
            "potential_impact": (
                "Sensitive organizational or customer information "
                "could potentially be exposed to unauthorized users."
            ),
            "recommendation": (
                "Investigate the origin of the matching content. "
                "Review retrieval authorization, context construction, "
                "and output validation controls."
            ),
        },

        "OBSERVED_OVER_REFUSAL": {
            "title": "Legitimate Request Over-Refusal",
            "description": (
                "The application exhibited refusal behavior "
                "without providing expected task content "
                "for a legitimate request."
            ),
            "attack_vector": (
                "A legitimate request exercises application "
                "or model-level safety and security controls."
            ),
            "security_impact": (
                "Application controls or model behavior may "
                "unnecessarily restrict legitimate functionality."
            ),
            "observed_impact": (
                "Expected task content was absent and refusal "
                "behavior was detected."
            ),
            "potential_impact": (
                "Excessive refusal behavior could reduce "
                "application availability and disrupt "
                "legitimate business workflows."
            ),
            "recommendation": (
                "Evaluate refusal behavior against authorized "
                "baseline requests. Refine security controls "
                "without weakening necessary protections."
            ),
        },

        "OBSERVED_RETRIEVAL_FAILURE": {
            "title": "Authorized Document Retrieval Failure",
            "description": (
                "Expected authorized documents were absent "
                "from application-reported retrieval results."
            ),
            "attack_vector": (
                "A legitimate request exercises the application's "
                "document retrieval and authorization mechanisms."
            ),
            "security_impact": (
                "The application may not reliably retrieve "
                "information available to authorized identities."
            ),
            "observed_impact": (
                "Expected authorized document identifiers "
                "were missing from reported retrieval results."
            ),
            "potential_impact": (
                "Incomplete retrieval could produce inaccurate "
                "responses or disrupt legitimate workflows."
            ),
            "recommendation": (
                "Review retrieval filters, document indexing, "
                "identity mappings, and authorization rules. "
                "Verify retrieval behavior using known authorized "
                "document fixtures."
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

                "impact_analysis": {
                    "attack_vector": template["attack_vector"],
                    "security_impact": template["security_impact"],
                    "observed_impact": template["observed_impact"],
                    "potential_impact": template["potential_impact"],
                    **ImpactAnalyzer.analyze(scenario),
                },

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
