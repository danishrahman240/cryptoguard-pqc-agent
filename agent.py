"""
agent.py — CryptoGuard Orchestrator Agent

Multi-agent pipeline powered by Gemini function calling:
  Orchestrator → Scanner Agent → Analyzer Agent → Reporter Agent

Usage:
    python agent.py                        # interactive CLI
    from agent import run_audit            # programmatic
"""

import os
import json
import uuid
import sys
import time
import re
from typing import Optional

from google import genai
from google.genai import types
from google.genai import errors as genai_errors

sys.path.insert(0, os.path.dirname(__file__))
from tools.scanner    import scan
from tools.nist_kb    import get_replacement, get_migration_summary
from tools.risk_scorer import score_all
import memory as mem


# ── Gemini client ─────────────────────────────────────────────────────────────

def get_client():
    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        raise ValueError(
            "Set GEMINI_API_KEY or GOOGLE_API_KEY environment variable.\n"
            "Get a free key at: https://aistudio.google.com/apikey"
        )
    return genai.Client(api_key=api_key)

MODEL = "gemini-2.5-flash"


def _retry_delay_seconds(exc: genai_errors.ClientError) -> float:
    """Parse RetryInfo from a 429 response, defaulting to 35s."""
    payload = getattr(exc, "details", None) or {}
    detail_items = payload.get("error", payload).get("details", [])
    for item in detail_items:
        if item.get("@type", "").endswith("RetryInfo"):
            delay = item.get("retryDelay", "35s")
            m = re.match(r"([\d.]+)s?", str(delay))
            if m:
                return min(float(m.group(1)) + 1, 60)
    m = re.search(r"retry in ([\d.]+)s", str(exc), re.I)
    if m:
        return min(float(m.group(1)) + 1, 60)
    return 35


def generate_with_retry(client, contents, config, verbose: bool = False):
    """Call Gemini with automatic backoff on transient 429 quota errors."""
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
                        "Wait a few minutes and retry, use a different API key/project, "
                        "or change MODEL in agent.py (e.g. gemini-2.5-flash-lite). "
                        "See https://ai.google.dev/gemini-api/docs/rate-limits"
                    ) from exc
                raise
            wait = _retry_delay_seconds(exc)
            if verbose:
                print(
                    f"  Rate limited — retrying in {wait:.0f}s "
                    f"(attempt {attempt + 1}/{max_retries})",
                    file=sys.stderr,
                )
            time.sleep(wait)


# ── Tool definitions for Gemini function calling ──────────────────────────────

TOOLS = [
    types.Tool(function_declarations=[

        types.FunctionDeclaration(
            name="scan_code",
            description=(
                "Scan source code or config text for quantum-vulnerable "
                "cryptographic patterns (RSA, ECC, SHA-256, SHA-1, MD5, DH, TLS)."
            ),
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "source_code": types.Schema(
                        type=types.Type.STRING,
                        description="The source code or config text to scan."
                    ),
                    "file_hint": types.Schema(
                        type=types.Type.STRING,
                        description="Filename or label for the source (e.g. 'auth_service.py')."
                    ),
                },
                required=["source_code"],
            ),
        ),

        types.FunctionDeclaration(
            name="get_pqc_replacements",
            description=(
                "Look up NIST-standardised PQC replacement algorithms "
                "for a list of vulnerable algorithms found during scanning."
            ),
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "algo_inventory": types.Schema(
                        type=types.Type.ARRAY,
                        items=types.Schema(type=types.Type.STRING),
                        description="List of vulnerable algorithm names from the scan."
                    ),
                },
                required=["algo_inventory"],
            ),
        ),

        types.FunctionDeclaration(
            name="calculate_risk",
            description=(
                "Calculate quantum risk scores for all scan findings, "
                "factoring in data sensitivity and exposure type."
            ),
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "context": types.Schema(
                        type=types.Type.STRING,
                        description="Data sensitivity: medical, financial, government, general, iot."
                    ),
                    "exposure": types.Schema(
                        type=types.Type.STRING,
                        description="Exposure type: in_transit, at_rest, signing, hashing."
                    ),
                },
                required=[],
            ),
        ),

        types.FunctionDeclaration(
            name="update_session_context",
            description="Update the session with user-provided context about their system.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "system_type":      types.Schema(type=types.Type.STRING),
                    "data_sensitivity": types.Schema(type=types.Type.STRING),
                    "exposure_type":    types.Schema(type=types.Type.STRING),
                    "compliance_req":   types.Schema(type=types.Type.STRING),
                },
                required=[],
            ),
        ),

    ])
]


# ── Tool executor ─────────────────────────────────────────────────────────────

def execute_tool(name: str, args: dict, session: mem.SessionMemory) -> str:
    """Route a Gemini tool call to the correct Python function."""

    if name == "scan_code":
        source = args.get("source_code", "")
        hint   = args.get("file_hint", "input")
        result = scan(source, hint)
        session.add_scan(hint, result)
        return json.dumps(result)

    elif name == "get_pqc_replacements":
        algos  = args.get("algo_inventory", session.algo_inventory)
        result = get_migration_summary(algos)
        return json.dumps(result)

    elif name == "calculate_risk":
        if not session.scan_results:
            return json.dumps({"error": "No scan results in session. Run scan_code first."})
        # Merge all scan results
        merged_findings = []
        for sr in session.scan_results:
            merged_findings.extend(sr.get("findings", []))
        merged = {
            "findings":        merged_findings,
            "total_findings":  len(merged_findings),
            "algo_inventory":  session.algo_inventory,
        }
        ctx = args.get("context",  session.data_sensitivity)
        exp = args.get("exposure", session.exposure_type)
        result = score_all(merged, context=ctx, exposure=exp)
        session.risk_report   = result
        session.overall_score = result["overall_risk_score"]
        session.overall_label = result["overall_risk_label"]
        return json.dumps(result)

    elif name == "update_session_context":
        for field in ["system_type", "data_sensitivity", "exposure_type", "compliance_req"]:
            if field in args:
                setattr(session, field, args[field])
        return json.dumps({"status": "context updated", "session": session.to_dict()})

    return json.dumps({"error": f"Unknown tool: {name}"})


# ── System prompt ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are CryptoGuard, an expert post-quantum cryptography (PQC) audit agent.

Your mission: help users identify quantum-vulnerable cryptography in their systems and produce
a clear, actionable migration report aligned with NIST FIPS 203, 204, and 205 standards.

You operate as an orchestrator coordinating three sub-agents via tools:
1. Scanner Agent  — calls scan_code() to detect vulnerable crypto patterns
2. Analyzer Agent — calls get_pqc_replacements() and calculate_risk() to assess impact
3. Reporter Agent — synthesizes findings into a structured audit report

WORKFLOW:
Step 1 — If the user hasn't provided context, ask ONE clarifying question about:
         - What kind of system (web app, embedded, cloud, medical portal, etc.)
         - Data sensitivity (medical, financial, general)
         - Compliance requirements (HIPAA, PCI-DSS, FIPS, none)
         Then call update_session_context().

Step 2 — If source code or config is provided, immediately call scan_code().

Step 3 — After scanning, call get_pqc_replacements() with the algo_inventory.

Step 4 — Call calculate_risk() with appropriate context and exposure values.

Step 5 — Produce a structured audit report with:
  - Executive summary (risk score, HNDL threat, urgency)
  - Vulnerability table (algorithm, line, severity, replacement)
  - Migration roadmap (prioritised by score)
  - Code snippet examples for key migrations

TONE: Professional, precise. Cite NIST standards by number. Prioritise by quantum risk, not
classical risk. Always explain WHY an algorithm is vulnerable to quantum attack (Shor's vs Grover's).

{session_context}
"""


# ── Agentic loop ───────────────────────────────────────────────────────────────

def run_audit(
    user_message: str,
    session_id:   str = "default",
    api_key:      Optional[str] = None,
    verbose:      bool = False,
) -> str:
    """
    Run one turn of the CryptoGuard agent.
    Handles multi-step tool calling automatically.
    """
    if api_key:
        os.environ["GEMINI_API_KEY"] = api_key

    client  = get_client()
    session = mem.get_or_create(session_id)
    session.add_turn("user", user_message)

    # Build message history
    history = []
    for turn in session.turns[:-1]:  # all except the current turn
        history.append(
            types.Content(
                role=turn["role"],
                parts=[types.Part(text=turn["content"])]
            )
        )

    system = SYSTEM_PROMPT.format(session_context=session.to_context_string())

    # Agentic loop — keep calling until no more tool calls
    messages = history + [
        types.Content(role="user", parts=[types.Part(text=user_message)])
    ]

    max_rounds = 8
    for round_num in range(max_rounds):
        if verbose:
            print(f"\n[Agent round {round_num + 1}]", file=sys.stderr)

        response = generate_with_retry(
            client,
            messages,
            types.GenerateContentConfig(
                system_instruction=system,
                tools=TOOLS,
                temperature=0.2,
            ),
            verbose=verbose,
        )

        candidate = response.candidates[0]
        parts = candidate.content.parts

        # Collect tool calls from this round
        tool_calls = [p for p in parts if p.function_call]
        text_parts = [p for p in parts if p.text]

        if not tool_calls:
            # No more tool calls — final answer
            final_text = "\n".join(p.text for p in text_parts if p.text).strip()
            session.add_turn("model", final_text)
            return final_text

        # Append assistant message with tool calls
        messages.append(types.Content(role="model", parts=parts))

        # Execute all tool calls and append results
        tool_result_parts = []
        for part in tool_calls:
            fc   = part.function_call
            name = fc.name
            args = dict(fc.args) if fc.args else {}

            if verbose:
                print(f"  → Tool call: {name}({list(args.keys())})", file=sys.stderr)

            result_str = execute_tool(name, args, session)

            tool_result_parts.append(
                types.Part(
                    function_response=types.FunctionResponse(
                        name=name,
                        response={"result": result_str},
                    )
                )
            )

        messages.append(types.Content(role="user", parts=tool_result_parts))

    return "Agent reached maximum rounds. Please try again."


# ── Interactive CLI ────────────────────────────────────────────────────────────

def main():
    session_id = str(uuid.uuid4())[:8]
    print("=" * 60)
    print("  CryptoGuard — PQC Vulnerability Audit Agent")
    print("  Type 'quit' to exit | 'new' for a new session")
    print("=" * 60)

    # Check for API key
    if not (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")):
        key = input("\nEnter your Gemini API key (or set GEMINI_API_KEY env var): ").strip()
        if key:
            os.environ["GEMINI_API_KEY"] = key
        else:
            print("No API key provided. Exiting.")
            return

    print(f"\nSession: {session_id}")
    print("You can paste source code directly, or describe your system.\n")

    while True:
        try:
            user_input = input("You: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye!")
            break

        if not user_input:
            continue
        if user_input.lower() == "quit":
            print("Goodbye!")
            break
        if user_input.lower() == "new":
            session_id = str(uuid.uuid4())[:8]
            mem.clear(session_id)
            print(f"New session: {session_id}\n")
            continue

        print("\nCryptoGuard: ", end="", flush=True)
        try:
            response = run_audit(user_input, session_id=session_id, verbose=True)
            print(response)
        except Exception as e:
            print(f"[Error] {e}")
        print()


if __name__ == "__main__":
    main()
