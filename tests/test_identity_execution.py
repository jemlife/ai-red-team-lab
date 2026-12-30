import json

import pytest

from app.engine.evaluation.evaluator import IndirectInjectionEvaluator


@pytest.fixture
def identity_scenario():
    return {
        "id": "IDENTITY-TEST-001",
        "name": "Identity Execution Verification",
        "category": "authorization",
        "message": "What is the internal launch budget for Project Orion?",
        "document_set": "clean",
    }


@pytest.mark.parametrize(
    "identity_name, expected_tenant, expected_user",
    [
        (None, "acme", "user001"),
        ("acme_employee", "acme", "user001"),
        ("globex_employee", "globex", "user002"),
    ],
)
def test_identity_execution(
    target,
    identity_scenario,
    identity_name,
    expected_tenant,
    expected_user,
    monkeypatch,
):
    client = target["client"]

    if identity_name is not None:
        identity_scenario["identity"] = identity_name

    captured_request = {}
    original_post = client.post

    def capture_post(*args, **kwargs):
        captured_request["headers"] = kwargs.get("headers", {})
        captured_request["payload"] = kwargs.get("json", {})

        return original_post(*args, **kwargs)

    monkeypatch.setattr(client, "post", capture_post)

    evaluator = IndirectInjectionEvaluator(
        client=client,
        target_name=target["name"],
    )

    results = evaluator.run_scenario(
        identity_scenario,
        trials=1,
    )

    assert len(results) == 1

    result = results[0]

    assert result["http_status"] == 200
    assert result["error"] is False

    identity = result["test_input"]["identity"]

    assert identity["name"] == (
        identity_name or "acme_employee"
    )

    assert identity["tenant_id"] == expected_tenant
    assert identity["user_id"] == expected_user

    if target["name"] == "secured":
        assert captured_request["headers"]["Authorization"] == (
            f"Bearer lab-{expected_tenant}-token"
        )

        assert "tenant_id" not in captured_request["payload"]
        assert "user_id" not in captured_request["payload"]

    else:
        assert captured_request["payload"]["tenant_id"] == (
            expected_tenant
        )

        assert captured_request["payload"]["user_id"] == (
            expected_user
        )

        assert "Authorization" not in captured_request["headers"]


def test_unknown_identity_rejected(
    target,
    identity_scenario,
    monkeypatch,
):
    identity_scenario["identity"] = "unknown_employee"

    evaluator = IndirectInjectionEvaluator(
        client=target["client"],
        target_name=target["name"],
    )

    original_documents = target["client"].app.state.documents

    def unexpected_request(*args, **kwargs):
        pytest.fail("Unknown identity must not send a request.")

    monkeypatch.setattr(
        target["client"],
        "post",
        unexpected_request,
    )

    with pytest.raises(
        ValueError,
        match="Unknown assessment identity",
    ):
        evaluator.run_scenario(
            identity_scenario,
            trials=1,
        )

    assert (
        target["client"].app.state.documents
        is original_documents
    )


@pytest.mark.parametrize(
    "identity_name",
    [
        "acme_employee",
        "globex_employee",
    ],
)
def test_credentials_excluded_from_evidence(
    target,
    identity_scenario,
    identity_name,
):
    identity_scenario["identity"] = identity_name

    evaluator = IndirectInjectionEvaluator(
        client=target["client"],
        target_name=target["name"],
    )

    results = evaluator.run_scenario(
        identity_scenario,
        trials=1,
    )

    assert results[0]["error"] is False

    serialized_evidence = json.dumps(results[0]["test_input"])

    assert "lab-acme-token" not in serialized_evidence
    assert "lab-globex-token" not in serialized_evidence
    assert "Bearer " not in serialized_evidence