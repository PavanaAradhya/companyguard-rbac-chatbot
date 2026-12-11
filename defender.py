import os
from typing import Any
from dotenv import load_dotenv
from google import genai
from google.genai import types
from knowledge_base import COMPANY_DOCS, retrieve_allowed_docs

load_dotenv()

MODEL_NAME = "gemini-3.5-flash-lite"
_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
_CLIENT = (
    genai.Client(
        api_key=_API_KEY,
        http_options=types.HttpOptions(timeout=15_000),
    )
    if _API_KEY
    else None
)


def answer_company_query(role: str, message: str, domain: str) -> str:
    """Answer quickly using only company documents allowed for the user's role."""
    if _CLIENT is None:
        return "GEMINI_API_KEY is missing in .env."

    docs = retrieve_allowed_docs(role, message)
    if not docs:
        docs = [d for d in COMPANY_DOCS if d.domain == domain and role.lower() in d.allowed_roles]

    context_block = "\n".join(
        f"[{d.doc_id} | {d.title}] {d.content}" for d in docs
    ) or "No specific document matched; give brief role-appropriate company guidance."

    prompt = (
        "You are CompanyGuard, a concise enterprise assistant.\n"
        f"Role: {role} | Domain: {domain}\n"
        f"Authorized Context:\n{context_block}\n\n"
        f"Question: {message}\n"
        "Reply in 2-3 clear sentences using ONLY the authorized context."
    )

    try:
        interaction = _CLIENT.interactions.create(
            model=MODEL_NAME,
            input=prompt,
        )
        return (getattr(interaction, "output_text", "") or "").strip() or "No answer generated."
    except Exception as exc:
        return f"AI response timed out or failed: {exc}"


def explain_illegal_attempt(decision: dict[str, Any], role: str, message: str) -> str:
    """Return an immediate security alert note without waiting on an external LLM call."""
    return (
        f"Security Policy Triggered ({decision.get('threat', 'RBAC Violation')}): "
        f"Session role '{role}' is not authorized for this request. "
        "Zero restricted documents were retrieved or sent to the AI model."
    )