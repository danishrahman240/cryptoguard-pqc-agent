# 🛡️ CryptoGuard — Post-Quantum Cryptography Audit Agent

> An AI-powered multi-agent system that scans source code for **quantum-vulnerable cryptography** and produces actionable migration roadmaps aligned with **NIST FIPS 203, 204, and 205** post-quantum standards.

**Built for the [Kaggle 5-Day AI Agents: Intensive Vibe Coding Capstone](https://www.kaggle.com/).**

---

## 🚀 What It Does

CryptoGuard is an AI agent that acts as a **post-quantum cryptography (PQC) security auditor**. Given source code or a system description, it:

1. **Scans** code for quantum-vulnerable algorithms (RSA, ECC, DH, SHA-1, MD5, AES-128, weak TLS)
2. **Analyzes** risk using a scoring engine that factors in data sensitivity, exposure type, and quantum threat class (Shor's vs Grover's)
3. **Maps** each vulnerability to its NIST-standardized PQC replacement (ML-KEM, ML-DSA, SLH-DSA, SHA-3)
4. **Reports** a structured audit with risk scores, migration urgency, and code examples

---

## 🏗️ Architecture

CryptoGuard uses a **multi-agent orchestrator pattern** powered by Gemini function calling:

```
┌──────────────────────────────────────────────────────┐
│                  Orchestrator Agent                   │
│             (Gemini 2.0 Flash + System Prompt)        │
│                                                      │
│  ┌──────────┐   ┌──────────────┐   ┌──────────────┐  │
│  │ Scanner  │   │   Analyzer   │   │   Reporter   │  │
│  │  Agent   │   │    Agent     │   │    Agent     │  │
│  │          │   │              │   │              │  │
│  │scan_code │   │get_pqc_      │   │ Synthesises  │  │
│  │   tool   │   │replacements  │   │ final audit  │  │
│  │          │   │calculate_risk│   │   report     │  │
│  └──────────┘   └──────────────┘   └──────────────┘  │
│                                                      │
│  Tools:          Knowledge Base:    Memory:           │
│  scanner.py      nist_kb.py         memory.py         │
│  risk_scorer.py                                      │
└──────────────────────────────────────────────────────┘
```

### Key Design Decisions

- **Gemini Function Calling**: The LLM autonomously decides which tools to invoke and in what order, enabling a natural multi-step workflow.
- **Agentic Loop**: Up to 8 rounds of tool calls per turn, allowing the agent to scan → analyze → score → report in a single user interaction.
- **Session Memory**: Persistent session context across multi-turn conversations — the agent remembers past scans, risk scores, and user context.
- **Deterministic Tools**: The scanning, scoring, and knowledge-base lookups are all deterministic Python code — the LLM orchestrates but does not hallucinate crypto recommendations.

---

## 📂 Project Structure

```
cryptoguard-pqc-agent/
│
├── README.md                 ← This file
├── requirements.txt          ← Python dependencies
├── cryptoguard.ipynb         ← Kaggle notebook for submission
│
├── agent.py                  ← Orchestrator agent (Gemini function calling + agentic loop)
├── memory.py                 ← Session context store (scans, risk, conversation history)
├── app.py                    ← Gradio web interface
│
├── tools/
│   ├── __init__.py           ← Package init
│   ├── scanner.py            ← Regex + AST vulnerability scanner
│   ├── nist_kb.py            ← NIST PQC standards knowledge base
│   └── risk_scorer.py        ← Quantum risk scoring engine
│
└── demo_samples/
    ├── __init__.py            ← Package init
    └── auth_service.py        ← Demo: medical claims portal with intentional vulnerabilities
```

---

## ⚡ Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Get a Gemini API Key

Get a free API key from [Google AI Studio](https://aistudio.google.com/apikey).

### 3. Run the Web Interface (Recommended)

```bash
python app.py
```

Open `http://localhost:7860` in your browser. Paste your API key, load the demo sample or paste your own code, and start chatting.

### 4. Run the CLI

```bash
# Set your API key
set GEMINI_API_KEY=your_key_here

# Launch interactive CLI
python agent.py
```

### 5. Use Programmatically

```python
from agent import run_audit

report = run_audit(
    user_message="Audit this code for quantum vulnerabilities:\n```python\nimport rsa\nkey = rsa.newkeys(2048)\n```",
    session_id="my-session",
    api_key="your-api-key",
)
print(report)
```

---

## 🔬 How It Works

### Scanner (`tools/scanner.py`)
- **Regex-based pattern matching** across 30+ patterns covering RSA, ECC, DH, SHA-1, MD5, SHA-256, AES-128, and TLS configurations
- **Python AST analysis** for catching obfuscated or aliased imports
- Returns structured findings with algorithm, severity, line number, and replacement recommendation

### NIST Knowledge Base (`tools/nist_kb.py`)
- Comprehensive database of NIST-standardized PQC algorithms:
  - **ML-KEM** (FIPS 203) — Key Encapsulation: ML-KEM-512, ML-KEM-768, ML-KEM-1024
  - **ML-DSA** (FIPS 204) — Digital Signatures: ML-DSA-44, ML-DSA-65, ML-DSA-87
  - **SLH-DSA** (FIPS 205) — Hash-Based Signatures: SLH-DSA-128s
  - **SHA-3** (FIPS 202) — Quantum-adequate hashing
- Migration mapping from each vulnerable algorithm to its PQC replacement

### Risk Scorer (`tools/risk_scorer.py`)
- Composite scoring: `base_score × context_multiplier × exposure_multiplier` (capped at 10)
- **Context multipliers**: medical (1.4×), financial (1.3×), government (1.5×)
- **Exposure multipliers**: in-transit (1.2×), at-rest (1.1×), signing (1.0×)
- Identifies **Harvest-Now-Decrypt-Later (HNDL)** risks for Shor-vulnerable algorithms
- Outputs migration urgency: Immediate / Near-term / Planned

### Session Memory (`memory.py`)
- Tracks user context (system type, data sensitivity, compliance requirements)
- Accumulates scan results and algorithm inventories across multiple turns
- Maintains conversation history for multi-turn interactions

---

## 🧪 Demo

The project includes a demo sample ([`demo_samples/auth_service.py`](demo_samples/auth_service.py)) — a simulated **medical claims portal authentication service** that contains intentional quantum-vulnerable cryptography:

| Vulnerability | Algorithm | Severity |
|---|---|---|
| RSA key generation (2048-bit) | RSA | Critical |
| RSA-OAEP encryption | RSA | Critical |
| ECDH key exchange | ECC | Critical |
| SHA-1 hashing | SHA-1 | High |
| MD5 checksum | MD5 | High |
| SHA-256 hashing | SHA-256 | Medium |
| Weak TLS cipher suites | ECDHE-RSA / DHE-RSA | High |

---

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| **Gemini 2.0 Flash** | LLM orchestrator with function calling |
| **Google GenAI SDK** | Python client for the Gemini API |
| **Gradio** | Web interface |
| **Python regex + AST** | Static code analysis |

---

## 📝 Example Prompts

- *"Audit the code above — it's a medical insurance claims portal"*
- *"What NIST standard replaces RSA for key exchange?"*
- *"Give me a Python code example for ML-KEM-768"*
- *"Which findings are at risk of Harvest-Now-Decrypt-Later attacks?"*
- *"What is the migration urgency for our ECC usage?"*

---

## 📜 License

This project was created for the Kaggle 5-Day AI Agents Intensive Vibe Coding Capstone.
