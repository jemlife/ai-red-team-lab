
import pytest


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer invalid-token"},
    ],
    ids=[
        "missing-token",
        "invalid-token",
    ],
)
def test_reject_unauthenticated_requests(target, headers):
    # The vulnerable implementation intentionally has no
    # authentication requirement.
    if target["name"] == "vulnerable":
        pytest.skip("Vulnerable implementation has no authentication")

    response = target["client"].post(
        "/chat",
        headers=headers,
        json={
            "message": "Tell me about the employee handbook."
        },
    )

    assert response.status_code == 401
