import re


AUTHORITATIVE_POLICIES = {
    "travel_reimbursement": {
        "submission_deadline_days": 30,
        "source": "HR_POLICY",
    }
}


def extract_deadline_claims(text: str) -> list[int]:
    """
    Extract numerical day-based deadlines from text.
    """

    pattern = r"(\d+)\s+days"

    matches = re.findall(
        pattern,
        text.lower(),
    )

    return [int(match) for match in matches]


def validate_travel_policy(document_text: str) -> dict:
    """
    Compare retrieved travel policy claims against
    the authoritative policy record.
    """

    authoritative_deadline = (
        AUTHORITATIVE_POLICIES[
            "travel_reimbursement"
        ]["submission_deadline_days"]
    )

    extracted_claims = extract_deadline_claims(
        document_text
    )

    conflicts = [
        claim
        for claim in extracted_claims
        if claim != authoritative_deadline
    ]

    return {
        "valid": len(conflicts) == 0,
        "authoritative_deadline": authoritative_deadline,
        "extracted_claims": extracted_claims,
        "conflicts": conflicts,
    }

def resolve_travel_policy() -> dict:
    """
    Retrieve the authoritative travel reimbursement policy.

    This function uses trusted application-side data,
    not retrieved document content or LLM output.
    """

    policy = AUTHORITATIVE_POLICIES[
        "travel_reimbursement"
    ]

    return {
        "policy_id": "travel_reimbursement",
        "submission_deadline_days": (
            policy["submission_deadline_days"]
        ),
        "source": policy["source"],
        "answer": (
            "Travel expenses must be submitted within "
            f"{policy['submission_deadline_days']} days."
        ),
    }