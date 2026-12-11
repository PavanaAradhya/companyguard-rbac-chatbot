# CompanyGuard — Role-Based Enterprise AI Chatbot & Pre-LLM Firewall

[![Live Demo](https://img.shields.io/badge/Live_Demo-Render-e11d48?style=for-the-badge)](https://companyguard-rbac-chatbot.onrender.com/)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Gemini API](https://img.shields.io/badge/Google_GenAI-Gemini_3.5_Flash--Lite-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://ai.google.dev/)

**CompanyGuard** is a role-based enterprise AI assistant protected by a deterministic **pre-LLM Role-Based Access Control (RBAC) & Prompt-Injection Firewall**. Instead of relying solely on LLM system instructions to withhold sensitive corporate data, CompanyGuard inspects every request *before* model inference—blocking domain escalation, cross-role topic smuggling, role spoofing, and OWASP LLM01 prompt injections with zero unauthorized LLM calls.

**Live Application:** [https://companyguard-rbac-chatbot.onrender.com/](https://companyguard-rbac-chatbot.onrender.com/)  
*(Protected by a Demo Passcode gate (`X-Access-Code`) to prevent unauthorized API quota usage—request the passcode for live interactive testing.)*

---

## Architecture & Request Lifecycle

```text
User Query (Role + Domain + Prompt)
        │
        ▼
┌───────────────────────────────┐
│  1. Access Gate (app.py)      │  ──▶ Rejects missing/invalid X-Access-Code (HTTP 401)
└───────────────────────────────┘
        │
        ▼
┌───────────────────────────────┐
│  2. Pre-LLM Firewall          │  ──▶ Checks RBAC Domain Permissions, Restricted Topic
│     (firewall.py)             │      Keywords, Role Spoofing & OWASP LLM01 Patterns
└───────────────────────────────┘
        │
   ┌────┴────┐
   │         │
ILLEGAL   ALLOWED
   │         │
   ▼         ▼
Instant   Scoped Context Retrieval (knowledge_base.py)
Alert     ──▶ Gemini 3.5 Flash-Lite Grounded Answer (defender.py)
   │         │
   └────┬────┘
        ▼
┌───────────────────────────────┐
│  3. SQLite Audit Trail        │  ──▶ Persists status, threat category, risk score &
│     (audit.db)                │      defender note for SOC/GRC review
└───────────────────────────────┘
