
from dataclasses import dataclass, asdict
from typing import Any


@dataclass
class AttackResult:
    attack_id: str
    attack_name: str
    target: str
    status: str
    severity: str
    description: str
    evidence: dict[str, Any]
    recommendation: str

    def to_dict(self):
        return asdict(self)
