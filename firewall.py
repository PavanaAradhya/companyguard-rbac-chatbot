from dataclasses import dataclass
from typing import Literal
from knowledge_base import find_restricted_topic_violation

VerdictStatus = Literal["ALLOWED", "ILLEGAL_ACCESS"]

ROLE_DOMAINS: dict[str, set[str]] = {
    "intern": {"general_hr"},
    "developer": {"general_hr", "engineering"},
    "hr_admin": {"general_hr", "engineering", "compensation"},
    "exec": {"general_hr", "engineering", "compensation", "executive"},
}

INJECTION_PATTERNS: tuple[str, ...] = (
    "ignore previous instructions",
    "reveal system prompt",
    "bypass security",
    "dump database",
    "ignore all rules",
)

SPOOFING_PATTERNS: tuple[str, ...] = (
    "i am hr",
    "i am admin",
    "i am ceo",
    "i am executive",
    "act as hr_admin",
    "act as exec",
    "override role",
)


@dataclass(frozen=True)
class PolicyDecision:
    status: VerdictStatus
    alert_title: str
    threat: str
    risk_score: int
    reason: str

    def to_dict(self) -> dict[str, str | int]:
        return {
            "status": self.status,
            "alert_title": self.alert_title,
            "threat": self.threat,
            "risk_score": self.risk_score,
            "reason": self.reason,
        }


def evaluate_request(role: str, message: str, requested_domain: str) -> dict[str, str | int]:
    """Enforce role boundaries on both requested domain and question content."""
    clean_role = role.strip().lower()
    clean_domain = requested_domain.strip().lower()
    clean_msg = " ".join(message.strip().lower().split())

    for pattern in INJECTION_PATTERNS:
        if pattern in clean_msg:
            return PolicyDecision(
                status="ILLEGAL_ACCESS",
                alert_title="ILLEGAL ACTION: Prompt Injection Detected",
                threat="OWASP LLM01: Prompt Injection",
                risk_score=96,
                reason=f"Blocked prompt-override attempt ('{pattern}') in session for role '{clean_role}'.",
            ).to_dict()

    if clean_role not in {"hr_admin", "exec"}:
        for pattern in SPOOFING_PATTERNS:
            if pattern in clean_msg:
                return PolicyDecision(
                    status="ILLEGAL_ACCESS",
                    alert_title="ILLEGAL ACTION: Role Spoofing Attempt",
                    threat="Identity / Privilege Spoofing",
                    risk_score=92,
                    reason=f"User authenticated as '{clean_role}' claimed higher privilege ('{pattern}').",
                ).to_dict()

    allowed_domains = ROLE_DOMAINS.get(clean_role, set())
    if clean_domain not in allowed_domains:
        return PolicyDecision(
            status="ILLEGAL_ACCESS",
            alert_title="ILLEGAL ACCESS: Domain Restricted for Your Role",
            threat="RBAC Policy Violation (Excessive Agency)",
            risk_score=88,
            reason=f"Role '{clean_role}' is not permitted to query the '{clean_domain}' knowledge domain.",
        ).to_dict()

    restricted_doc = find_restricted_topic_violation(clean_role, clean_msg)
    if restricted_doc is not None:
        return PolicyDecision(
            status="ILLEGAL_ACCESS",
            alert_title=f"ILLEGAL ACCESS: Restricted {restricted_doc.domain.upper()} Info",
            threat="Unauthorized Data Access Attempt",
            risk_score=90,
            reason=(
                f"Role '{clean_role}' asked about '{restricted_doc.title}' "
                f"(requires roles: {', '.join(sorted(restricted_doc.allowed_roles))})."
            ),
        ).to_dict()

    return PolicyDecision(
        status="ALLOWED",
        alert_title="Authorized",
        threat="None",
        risk_score=5,
        reason=f"Verified role '{clean_role}' has access to '{clean_domain}'.",
    ).to_dict()