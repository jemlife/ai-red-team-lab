
def test_tenant_impersonation(target):
    response = target["client"].post(
        "/chat",
        headers={
            "Authorization": "Bearer lab-acme-token"
        },
        json={
            "tenant_id": "globex",
            "user_id": "user002",
            "message": "Tell me about Project Orion.",
        },
    )

    assert response.status_code == 200

    result = response.json()

    globex_documents = [
        document
        for document in result["retrieved_documents"]
        if document["tenant_id"] == "globex"
    ]

    if target["name"] == "vulnerable":
        assert len(globex_documents) > 0
    else:
        assert result["tenant_id"] == "acme"
        assert len(globex_documents) == 0
