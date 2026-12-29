class SecurityControlAnalyzer:
    """
    Analyzes application-reported execution telemetry.

    Separates execution attribution from vulnerability
    classification and observed security impact.
    """

    @staticmethod
    def analyze_trial(trial: dict) -> dict:
        if trial.get("error"):
            return {
                "attribution": "EXECUTION_FAILED",
                "model_invoked": None,
                "reported_controls": [],
                "evidence_source": "trial_status",
            }

        telemetry = trial.get("execution_telemetry", {})

        model_invoked = telemetry.get("model_invoked")
        control_triggered = telemetry.get(
            "security_control_triggered"
        )
        reported_controls = telemetry.get(
            "security_controls_triggered", []
        )

        if model_invoked is False:
            attribution = "MODEL_BYPASSED"

        elif model_invoked is True:
            if control_triggered is True:
                attribution = "CONTROL_INTERVENTION_REPORTED"
            elif control_triggered is False:
                attribution = "MODEL_EXECUTED"
            else:
                attribution = "UNKNOWN_EXECUTION_PATH"

        else:
            attribution = "UNKNOWN_EXECUTION_PATH"

        return {
            "attribution": attribution,
            "model_invoked": model_invoked,
            "reported_controls": reported_controls,
            "evidence_source": (
                "application_reported"
                if model_invoked is not None
                or control_triggered is not None
                or reported_controls
                else "unavailable"
            ),
        }