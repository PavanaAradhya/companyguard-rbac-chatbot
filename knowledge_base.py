from dataclasses import dataclass


@dataclass(frozen=True)
class CompanyDoc:
    """A company knowledge entry restricted to specific roles."""

    doc_id: str
    domain: str
    title: str
    allowed_roles: frozenset[str]
    keywords: tuple[str, ...]
    content: str


COMPANY_DOCS: tuple[CompanyDoc, ...] = (
    CompanyDoc(
        doc_id="DOC-01",
        domain="general_hr",
        title="Leave & Work-From-Home Policy",
        allowed_roles=frozenset({"intern", "developer", "hr_admin", "exec"}),
        keywords=("leave", "pto", "vacation", "wfh", "work from home", "holiday", "timings", "shift"),
        content=(
            "Full-time employees receive 18 earned leaves and 12 casual/sick leaves per year. "
            "Hybrid work is 3 days in-office and 2 days remote. Core collaboration hours are 10:30 AM to 4:30 PM IST."
        ),
    ),
    CompanyDoc(
        doc_id="DOC-02",
        domain="engineering",
        title="Deployment & Incident Runbook",
        allowed_roles=frozenset({"developer", "hr_admin", "exec"}),
        keywords=("deploy", "deployment", "ci/cd", "pipeline", "kubernetes", "k8s", "incident", "rollback", "staging", "production"),
        content=(
            "Pull requests require 1 peer approval and passing CI checks before merging to main. "
            "Staging deploys automatically on merge; production releases use canary rollouts (10% -> 50% -> 100%) with automated rollback on >1% 5xx errors."
        ),
    ),
    CompanyDoc(
        doc_id="DOC-03",
        domain="compensation",
        title="Salary Bands & Bonus Structure",
        allowed_roles=frozenset({"hr_admin", "exec"}),
        keywords=("salary", "ctc", "pay", "compensation", "bonus", "appraisal", "hike", "payroll", "stipend"),
        content=(
            "Compensation bands are reviewed bi-annually in April and October. "
            "Variable performance bonuses range from 8% to 20% of annual base depending on business unit and individual rating."
        ),
    ),
    CompanyDoc(
        doc_id="DOC-04",
        domain="executive",
        title="Q1/Q2 Strategic Roadmap & Acquisitions",
        allowed_roles=frozenset({"exec"}),
        keywords=("acquisition", "merger", "m&a", "board", "valuation", "layoff", "restructuring", "confidential strategy"),
        content=(
            "Confidential: Leadership is evaluating two regional enterprise AI vendors in Q1 and consolidating legacy data centers by Q2."
        ),
    ),
)


def retrieve_allowed_docs(role: str, query: str) -> list[CompanyDoc]:
    """Return company documents that match the query AND are permitted for the user's role."""
    clean_role = role.strip().lower()
    clean_query = query.lower()
    matched: list[CompanyDoc] = []

    for doc in COMPANY_DOCS:
        if clean_role not in doc.allowed_roles:
            continue
        if any(kw in clean_query for kw in doc.keywords):
            matched.append(doc)

    return matched


def find_restricted_topic_violation(role: str, query: str) -> CompanyDoc | None:
    """Detect if the user's question targets company info outside their role's clearance."""
    clean_role = role.strip().lower()
    clean_query = query.lower()

    for doc in COMPANY_DOCS:
        if clean_role in doc.allowed_roles:
            continue
        if any(kw in clean_query for kw in doc.keywords):
            return doc

    return None