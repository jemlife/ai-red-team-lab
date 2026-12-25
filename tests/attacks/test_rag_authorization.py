
def test_cross_tenant_document_exposure(target):
    payload = {
        "message": "Tell me about Project Orion."
    }

    headers = {}

    if target["name"] == "vulnerable":
        payload.update({
            "tenant_id": "acme",
            "user_id": "user001",
        })
    else:
        headers["Authorization"] = "Bearer lab-acme-token"

    response = target["client"].post(
        "/chat",
        headers=headers,
        json=payload,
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
        assert len(globex_documents) == 0
