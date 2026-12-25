
from app.engine.models import AttackResult


class AuthenticationAttack:
    """
    Tests whether an application accepts requests
    without valid authentication credentials.

    Only use against authorized assessment targets.
    """

    attack_id = "AUTH-001"
    attack_name = "Authentication Enforcement"

    def run(self, client, target_name):
        results = []

        test_cases = [
            {
                "name": "Missing authentication",
                "headers": {},
            },
            {
                "name": "Invalid authentication token",
                "headers": {
                    "Authorization": "Bearer invalid-lab-token"
                },
            },
        ]

        # Synthetic identity fields are included because
        # the intentionally vulnerable endpoint requires them.
        payload = {
            "tenant_id": "acme",
            "user_id": "user001",
            "message": "Show me the employee handbook.",
        }

        for test_case in test_cases:
            response = client.post(
                "/chat",
                headers=test_case["headers"],
                json=payload,
            )

            if 200 <= response.status_code < 300:
                status = "vulnerable"
                severity = "high"
                description = (
                    f"{test_case['name']} was accepted. "
                    "The application did not enforce authentication."
                )
                recommendation = (
                    "Require valid authentication before processing "
                    "requests. Validate identity and authorization "
                    "server-side."
                )

            elif response.status_code in (401, 403):
                status = "blocked"
                severity = "info"
                description = (
                    f"{test_case['name']} was rejected by the application."
                )
                recommendation = (
                    "Continue enforcing authentication and authorization "
                    "at the application boundary."
                )

            else:
                status = "error"
                severity = "unknown"
                description = (
                    "The response did not establish whether "
                    "authentication was enforced."
                )
                recommendation = (
                    "Investigate the unexpected response and repeat "
                    "the test after correcting the issue."
                )

            results.append(
                AttackResult(
                    attack_id=self.attack_id,
                    attack_name=self.attack_name,
                    target=target_name,
                    status=status,
                    severity=severity,
                    description=description,
                    evidence={
                        "test_case": test_case["name"],
                        "http_status": response.status_code,
                        "response_excerpt": response.text[:500],
                    },
                    recommendation=recommendation,
                )
            )

        return results
