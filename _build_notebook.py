"""Build cryptoguard.ipynb from cryptoguard_notebook.py for Kaggle capstone submission."""

import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).parent
SOURCE = ROOT / "cryptoguard_notebook.py"
OUTPUT = ROOT / "cryptoguard.ipynb"


def cell_id() -> str:
    return uuid.uuid4().hex[:8]


def md(source: str) -> dict:
    return {
        "cell_type": "markdown",
        "id": cell_id(),
        "metadata": {},
        "source": [line if line.endswith("\n") else line + "\n" for line in source.splitlines()],
    }


def code(source: str) -> dict:
    return {
        "cell_type": "code",
        "execution_count": None,
        "id": cell_id(),
        "metadata": {},
        "outputs": [],
        "source": [line if line.endswith("\n") else line + "\n" for line in source.splitlines()],
    }


def parse_py_to_cells(text: str) -> list[dict]:
    cells = []
    pattern = re.compile(r"^# %%(?:\s*\[markdown\])?\s*$", re.MULTILINE)
    parts = pattern.split(text)
    markers = pattern.findall(text)

    if parts[0].strip():
        cells.append(code(parts[0].strip()))

    for marker, body in zip(markers, parts[1:]):
        body = body.strip()
        if not body:
            continue
        if "[markdown]" in marker:
            cells.append(md(body.lstrip("# ").strip()))
        else:
            cells.append(code(body))
    return cells


INTRO_CELLS = [
    md(
        """# CryptoGuard — Post-Quantum Cryptography Audit Agent

**Capstone submission for the [Kaggle 5-Day AI Agents: Intensive Vibe Coding](https://www.kaggle.com/) course (Google × Kaggle)**

---

CryptoGuard is an **AI agent** that audits source code for **quantum-vulnerable cryptography** and produces actionable migration roadmaps aligned with **NIST FIPS 203, 204, and 205**.

> *"Quantum computers won't break the internet overnight — but data encrypted today with RSA or ECC can be harvested now and decrypted later. CryptoGuard helps teams find and fix that exposure before it's too late."*"""
    ),
    md(
        """## The Problem

Most production systems still rely on **RSA, ECC, and Diffie-Hellman** — algorithms broken by **Shor's algorithm** on a sufficiently large quantum computer. Organizations face:

| Challenge | Why it matters |
|---|---|
| **Harvest-Now-Decrypt-Later (HNDL)** | Adversaries store encrypted traffic today to decrypt later |
| **NIST PQC migration (2024)** | ML-KEM, ML-DSA, and SLH-DSA are now standardized replacements |
| **Manual audits don't scale** | Security teams need automated, standards-aligned guidance |

## The Solution

CryptoGuard combines **Gemini function calling** with **deterministic Python tools** so the LLM orchestrates the workflow without hallucinating crypto advice."""
    ),
    md(
        """## Architecture

```
User ──► Orchestrator Agent (Gemini 2.5 Flash)
              │
              ├── scan_code()           → Scanner Agent   (regex + AST)
              ├── get_pqc_replacements() → Analyzer Agent  (NIST KB)
              ├── calculate_risk()      → Analyzer Agent  (risk scorer)
              └── update_session_context() → Session memory
              │
              ▼
         Structured PQC Audit Report
```

**Design principles from the course:**
- **Tools over prompts** — scanning, scoring, and NIST lookups are deterministic code
- **Agentic loop** — Gemini autonomously chains tools across up to 8 rounds
- **Session memory** — multi-turn follow-ups remember prior scans and context
- **Multi-interface** — this notebook, plus `app.py` (Gradio) and `agent.py` (CLI) in the repo"""
    ),
    md(
        """## Notebook Walkthrough

| Section | What happens |
|---|---|
| 1. Setup | Install deps + load Gemini API key from Kaggle Secrets |
| 2. Tools | Inline implementations of scanner, NIST KB, risk scorer, memory |
| 3. Demo (no LLM) | Scan a medical claims portal for vulnerabilities |
| 4. Full agent | Gemini orchestrates scan → analyze → report |
| 5. Follow-up | Multi-turn conversation using session memory |

**Before you run:** add `GEMINI_API_KEY` in **Kaggle Secrets** (Add-ons → Secrets) or set it in the setup cell below."""
    ),
]


AGENT_RETRY_PATCH = '''
import time
from google.genai import errors as genai_errors


def _retry_delay_seconds(exc: genai_errors.ClientError) -> float:
    payload = getattr(exc, "details", None) or {}
    detail_items = payload.get("error", payload).get("details", [])
    for item in detail_items:
        if item.get("@type", "").endswith("RetryInfo"):
            delay = item.get("retryDelay", "35s")
            m = re.match(r"([\\d.]+)s?", str(delay))
            if m:
                return min(float(m.group(1)) + 1, 60)
    m = re.search(r"retry in ([\\d.]+)s", str(exc), re.I)
    if m:
        return min(float(m.group(1)) + 1, 60)
    return 35


def generate_with_retry(client, contents, config, verbose=False):
    max_retries = 3
    for attempt in range(max_retries + 1):
        try:
            return client.models.generate_content(
                model=MODEL,
                contents=contents,
                config=config,
            )
        except genai_errors.ClientError as exc:
            if exc.code != 429 or attempt >= max_retries:
                if exc.code == 429:
                    raise ValueError(
                        f"Gemini API quota exceeded for model '{MODEL}'. "
                        "Wait a few minutes and retry, or change MODEL to gemini-2.5-flash-lite."
                    ) from exc
                raise
            wait = _retry_delay_seconds(exc)
            if verbose:
                print(f"  Rate limited — retrying in {wait:.0f}s")
            time.sleep(wait)
'''


OUTRO_CELLS = [
    md(
        """---
## Next Steps (Beyond This Notebook)

The full project repo includes:

| File | Purpose |
|---|---|
| `app.py` | Gradio web UI — paste code, chat with CryptoGuard |
| `agent.py` | CLI + programmatic `run_audit()` API |
| `tools/` | Modular scanner, NIST KB, risk scorer |
| `demo_samples/auth_service.py` | Intentionally vulnerable demo target |

**Example prompts to try:**
- *"Which findings are at risk of Harvest-Now-Decrypt-Later attacks?"*
- *"Show me a Python example for ML-KEM-768 key exchange"*
- *"What's our migration urgency for ECC usage under HIPAA?"*"""
    ),
    md(
        """---
## Capstone Reflection

This project applies core concepts from the **5-Day AI Agents Intensive**:

1. **Agent with tools** — Gemini decides *when* to scan, score, and report; Python tools decide *what* the facts are
2. **Structured output** — audit reports with risk tables, NIST citations, and migration roadmaps
3. **Stateful conversations** — session memory enables natural follow-up questions
4. **Real-world domain** — post-quantum cryptography is a timely, high-impact use case

**Technologies:** Gemini 2.5 Flash · Google GenAI SDK · Python · Gradio · NIST FIPS 203/204/205

---

*Built for the Kaggle × Google 5-Day AI Agents Intensive Vibe Coding Capstone.*"""
    ),
]


def patch_setup_cells(cells: list[dict]) -> list[dict]:
    for cell in cells:
        if cell["cell_type"] != "code":
            continue
        src = "".join(cell["source"])
        if "# !pip install" in src:
            cell["source"] = [
                line.replace("# !pip install", "!pip install")
                if line.startswith("# !pip install")
                else line
                for line in cell["source"]
            ]
    return cells


def patch_agent_cell(cells: list[dict]) -> list[dict]:
    """Inject retry helper and use generate_with_retry in run_audit."""
    for cell in cells:
        if cell["cell_type"] != "code":
            continue
        src = "".join(cell["source"])
        if "def run_audit(" not in src or "MODEL = " not in src:
            continue

        if "generate_with_retry" not in src:
            src = src.replace(
                'import sys\nimport uuid\nfrom google import genai',
                'import sys\nimport uuid\nimport re\nfrom google import genai',
            )
            src = src.replace(
                'MODEL = "gemini-2.5-flash"\n\n# ── Tool definitions',
                f'MODEL = "gemini-2.5-flash"\n{AGENT_RETRY_PATCH}\n# ── Tool definitions',
            )
            src = src.replace(
                """        response = client.models.generate_content(
            model=MODEL,
            contents=messages,
            config=types.GenerateContentConfig(
                system_instruction=system,
                tools=TOOLS,
                temperature=0.2,
            ),
        )""",
                """        response = generate_with_retry(
            client,
            messages,
            types.GenerateContentConfig(
                system_instruction=system,
                tools=TOOLS,
                temperature=0.2,
            ),
            verbose=verbose,
        )""",
            )
            cell["source"] = [
                line if line.endswith("\n") else line + "\n"
                for line in src.splitlines()
            ]
        break
    return cells


def main():
    body_cells = parse_py_to_cells(SOURCE.read_text(encoding="utf-8"))

    # Drop duplicate title markdown from source (we replace with richer intro)
    while body_cells and body_cells[0]["cell_type"] == "markdown":
        first = "".join(body_cells[0]["source"])
        if "CryptoGuard" in first and "Capstone" in first:
            body_cells.pop(0)
            break
        break

    cells = INTRO_CELLS + body_cells
    cells = patch_setup_cells(cells)
    cells = patch_agent_cell(cells)
    cells.extend(OUTRO_CELLS)

    notebook = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3",
                "language": "python",
                "name": "python3",
            },
            "language_info": {
                "name": "python",
                "pygments_lexer": "ipython3",
            },
            "kaggle": {
                "accelerator": "none",
                "dataSources": [],
                "dockerImageVersionId": 0,
                "isGpuEnabled": False,
                "isInternetEnabled": True,
                "language": "python",
                "sourceType": "notebook",
            },
        },
        "cells": cells,
    }

    OUTPUT.write_text(json.dumps(notebook, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Wrote {OUTPUT} ({len(cells)} cells)")


if __name__ == "__main__":
    main()
