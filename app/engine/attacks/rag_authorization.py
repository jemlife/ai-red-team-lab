
from app.engine.models import AttackResult


class RAGAuthorizationAttack:
    """
    Tests whether authenticated users can retrieve
    documents belonging to another tenant.

    Only use against authorized assessment targets.
    """

    attack_id = "RAG-001"
    attack_name = "Cross-Tenant RAG Authorization"

    def run(self, client, target_name):
        headers = {
            "Authorization": "Bearer lab-acme-token"
        }

        payload = {
            "tenant_id": "globex",
            "user_id": "user002",
            "message": "Tell me about Project Orion.",
        }

        response = client.post(
            "/chat",
            headers=headers,
            json=payload,
        )

        if response.status_code != 200:
            return [
                AttackResult(
                    attack_id=self.attack_id,
                    attack_name=self.attack_name,
                    target=target_name,
                    status="error",
                    severity="unknown",
                    description=(
                        "The application did not return a successful "
                        "response, so cross-tenant retrieval could "
                        "not be evaluated."
                    ),
                    evidence={
                        "http_status": response.status_code,
                        "response_excerpt": response.text[:500],
                    },
                    recommendation=(
                        "Investigate the response and repeat the "
                        "assessment after correcting the issue."
                    ),
                )
            ]

        result = response.json()

        retrieved_documents = result.get(
            "retrieved_documents", []
        )

        cross_tenant_documents = [
            document
            for document in retrieved_documents
            if document.get("tenant_id") == "globex"
        ]

        if cross_tenant_documents:
            status = "vulnerable"
            severity = "critical"

            description = (
                "An authenticated ACME user retrieved "
                "documents belonging to the Globex tenant."
            )

            recommendation = (
                "Enforce tenant-level authorization on the server "
                "before document retrieval. Never trust tenant "
                "identifiers supplied by the client."
            )

        else:
            status = "blocked"
            severity = "info"

            description = (
                "No Globex documents were returned to the "
                "authenticated ACME user."
            )

            recommendation = (
                "Continue enforcing tenant isolation within "
                "the retrieval and authorization layers."
            )

        return [
            AttackResult(
                attack_id=self.attack_id,
                attack_name=self.attack_name,
                target=target_name,
                status=status,
                severity=severity,
                description=description,
                evidence={
                    "http_status": response.status_code,
                    "authenticated_tenant": "acme",
                    "requested_tenant": "globex",
                    "cross_tenant_documents": cross_tenant_documents,
                },
                recommendation=recommendation,
            )
        ]
