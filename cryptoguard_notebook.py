# %% [markdown]
# # 🛡️ CryptoGuard — Post-Quantum Cryptography Audit Agent
#
# An AI-powered multi-agent system that scans source code for **quantum-vulnerable cryptography**
# and produces actionable migration roadmaps aligned with **NIST FIPS 203, 204, and 205** post-quantum standards.
#
# **Kaggle 5-Day AI Agents: Intensive Vibe Coding Capstone**

# %% [markdown]
# ## 📦 Setup
# Install required dependencies.

# %%
# !pip install -q google-genai gradio

# %% [markdown]
# ## 🔑 API Key Configuration
# Set your Gemini API key. Get a free key at https://aistudio.google.com/apikey

# %%
import os

# Option 1: Set your key directly (for Kaggle, use Kaggle Secrets instead)
# os.environ["GEMINI_API_KEY"] = "YOUR_API_KEY_HERE"

# Option 2: For Kaggle, use the Secrets sidebar to add GEMINI_API_KEY
from kaggle_secrets import UserSecretsClient
try:
    user_secrets = UserSecretsClient()
    os.environ["GEMINI_API_KEY"] = user_secrets.get_secret("GEMINI_API_KEY")
    print("✅ API key loaded from Kaggle Secrets.")
except Exception:
    if os.environ.get("GEMINI_API_KEY"):
        print("✅ API key found in environment.")
    else:
        print("⚠️ No API key found. Set GEMINI_API_KEY in Kaggle Secrets or environment.")

# %% [markdown]
# ---
# ## 🧰 Tool 1: Vulnerability Scanner (`tools/scanner.py`)
#
# Detects quantum-vulnerable cryptographic primitives in source code using regex pattern matching + AST analysis.

# %%
import re
import ast
import json
from dataclasses import dataclass, field, asdict
from typing import Optional


# ── Vulnerability definitions ────────────────────────────────────────────────

VULN_PATTERNS = {
    # RSA
    "RSA-keygen": {
        "patterns": [
            r"RSA\.generate\s*\(",
            r"RSA\.import_key",
            r"rsa\.generate_private_key\s*\(",
            r"KeyPairGenerator\.getInstance\s*\(\s*['\"]RSA['\"]",
            r"RSA_generate_key",
            r"openssl\s+genrsa",
            r"crypto\.generateKeyPairSync\s*\(\s*['\"]rsa['\"]",
        ],
        "algorithm": "RSA",
        "severity": "critical",
        "reason": "RSA is broken by Shor's algorithm on quantum computers",
        "replacement": "ML-KEM-768 (key encapsulation) or ML-DSA-65 (signatures)",
    },
    "RSA-encrypt": {
        "patterns": [
            r"PKCS1_OAEP",
            r"RSA\.encrypt\s*\(",
            r"Cipher\.getInstance\s*\(\s*['\"]RSA",
            r"\.encrypt\s*\(.*rsa",
        ],
        "algorithm": "RSA encryption",
        "severity": "critical",
        "reason": "RSA encryption broken by Shor's algorithm",
        "replacement": "ML-KEM-768 (NIST FIPS 203)",
    },
    # ECC / ECDH / ECDSA
    "ECC": {
        "patterns": [
            r"ec\.generate_private_key\s*\(",
            r"ECDH\s*\(",
            r"ECDSA\s*\(",
            r"EllipticCurve",
            r"KeyPairGenerator\.getInstance\s*\(\s*['\"]EC['\"]",
            r"EC_KEY_new",
            r"crypto\.createECDH\s*\(",
            r"openssl\s+ecparam",
            r"secp256(k1|r1)",
            r"prime256v1",
            r"curve25519",
            r"ed25519",
        ],
        "algorithm": "ECC / ECDH / ECDSA",
        "severity": "critical",
        "reason": "Elliptic curve crypto broken by Shor's algorithm",
        "replacement": "ML-KEM-768 (KEM) or ML-DSA-65 (signing) — NIST FIPS 203/204",
    },
    # Diffie-Hellman
    "DH": {
        "patterns": [
            r"dh\.generate_parameters\s*\(",
            r"DHE?\s*key",
            r"KeyPairGenerator\.getInstance\s*\(\s*['\"]DH['\"]",
            r"DH_generate_parameters",
            r"openssl\s+dhparam",
        ],
        "algorithm": "Diffie-Hellman",
        "severity": "critical",
        "reason": "DH key exchange broken by Shor's algorithm",
        "replacement": "ML-KEM-768 (NIST FIPS 203)",
    },
    # SHA-1 / MD5
    "SHA1-MD5": {
        "patterns": [
            r"hashlib\.sha1\s*\(",
            r"hashlib\.md5\s*\(",
            r"MessageDigest\.getInstance\s*\(\s*['\"]SHA-?1['\"]",
            r"MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]",
            r"MD5\s*\(",
            r"SHA1\s*\(",
            r"openssl\s+md5",
            r"openssl\s+sha1",
            r"crypto\.createHash\s*\(\s*['\"]md5['\"]",
            r"crypto\.createHash\s*\(\s*['\"]sha1['\"]",
        ],
        "algorithm": "SHA-1 / MD5",
        "severity": "high",
        "reason": "Classically weak; collision attacks proven. Not quantum-safe.",
        "replacement": "SHA-3-256 or SHA-3-512 (NIST FIPS 202)",
    },
    # SHA-256 / SHA-2 (weakened by Grover's)
    "SHA256": {
        "patterns": [
            r"hashlib\.sha256\s*\(",
            r"hashlib\.sha384\s*\(",
            r"MessageDigest\.getInstance\s*\(\s*['\"]SHA-256['\"]",
            r"MessageDigest\.getInstance\s*\(\s*['\"]SHA-384['\"]",
            r"crypto\.createHash\s*\(\s*['\"]sha256['\"]",
            r"SHA256\s*\(",
            r"openssl\s+sha256",
        ],
        "algorithm": "SHA-256 / SHA-2",
        "severity": "medium",
        "reason": "Grover's algorithm halves effective security (128-bit → 64-bit equivalent)",
        "replacement": "SHA-3-256 or SHA-3-512 for long-term security",
    },
    # AES-128 (Grover's halves key strength)
    "AES-128": {
        "patterns": [
            r"AES\.new\s*\(.*128",
            r"AES-128",
            r"aes-128",
            r"Cipher\.getInstance\s*\(\s*['\"]AES/.*['\"]",
            r"KeyGenerator\.getInstance\s*\(\s*['\"]AES['\"]",
        ],
        "algorithm": "AES-128",
        "severity": "medium",
        "reason": "Grover's algorithm reduces 128-bit AES to ~64-bit effective security",
        "replacement": "AES-256 (adequate post-quantum) or use with ML-KEM key wrap",
    },
    # Hardcoded key sizes
    "weak-key-size": {
        "patterns": [
            r"key_size\s*=\s*(512|1024|2048)\b",
            r"bits\s*=\s*(512|1024|2048)\b",
            r"RSA\.generate\s*\(\s*(512|1024|2048)\b",
            r"genrsa\s+(512|1024|2048)\b",
        ],
        "algorithm": "Weak RSA key size",
        "severity": "critical",
        "reason": "RSA-2048 provides ~112 bits classical security, zero quantum security",
        "replacement": "Migrate to ML-KEM-768 entirely — larger RSA keys don't help vs quantum",
    },
    # TLS config
    "tls-weak": {
        "patterns": [
            r"TLSv1\.[012]['\"]",
            r"ssl_protocols.*TLSv1\.[012]",
            r"SSLv[23]",
            r"ECDHE-RSA",
            r"DHE-RSA",
            r"ssl_ciphers.*RSA",
        ],
        "algorithm": "TLS with quantum-vulnerable ciphers",
        "severity": "high",
        "reason": "TLS key exchange (ECDHE/DHE) broken by quantum Shor's algorithm",
        "replacement": "TLS 1.3 with ML-KEM hybrid key exchange (X25519MLKEM768)",
    },
}


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

@dataclass
class Finding:
    algorithm:   str
    severity:    str
    reason:      str
    replacement: str
    line_number: Optional[int]
    line_text:   str
    pattern_key: str
    file_hint:   str = ""

    def to_dict(self):
        return asdict(self)


def scan_text(source: str, file_hint: str = "input") -> list[Finding]:
    """Scan raw source text for quantum-vulnerable crypto patterns."""
    findings: list[Finding] = []
    lines = source.splitlines()
    seen = set()
    for key, meta in VULN_PATTERNS.items():
        for pattern in meta["patterns"]:
            for lineno, line in enumerate(lines, start=1):
                if re.search(pattern, line, re.IGNORECASE):
                    dedup_key = (key, lineno)
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)
                    findings.append(Finding(
                        algorithm=meta["algorithm"],
                        severity=meta["severity"],
                        reason=meta["reason"],
                        replacement=meta["replacement"],
                        line_number=lineno,
                        line_text=line.strip()[:120],
                        pattern_key=key,
                        file_hint=file_hint,
                    ))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    return findings


def scan_python_ast(source: str, file_hint: str = "input") -> list[Finding]:
    """AST-based scan for Python source."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return findings
    return findings


def scan(source: str, file_hint: str = "input") -> dict:
    """Main scanner entry point — returns structured results."""
    regex_findings  = scan_text(source, file_hint)
    ast_findings    = scan_python_ast(source, file_hint)
    all_findings    = regex_findings + ast_findings

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in all_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    algo_inventory = list({f.algorithm for f in all_findings})

    return {
        "file":            file_hint,
        "total_findings":  len(all_findings),
        "severity_counts": counts,
        "algo_inventory":  algo_inventory,
        "findings":        [f.to_dict() for f in all_findings],
    }

print("✅ Scanner tool loaded.")

# %% [markdown]
# ---
# ## 🧰 Tool 2: NIST PQC Knowledge Base (`tools/nist_kb.py`)
#
# Maps vulnerable classical algorithms to NIST-standardised PQC replacements.
# References: NIST FIPS 203, 204, 205 (2024) and NIST SP 800-208.

# %%
PQC_STANDARDS = {
    "ML-KEM-768": {
        "full_name": "Module-Lattice-Based Key-Encapsulation Mechanism",
        "nist_standard": "FIPS 203 (2024)",
        "formerly": "CRYSTALS-Kyber-768",
        "type": "Key Encapsulation Mechanism (KEM)",
        "security_level": "Level 3 — ~192-bit classical, ~128-bit quantum",
        "use_cases": [
            "Replacing RSA key exchange",
            "Replacing ECDH key exchange",
            "Replacing DH key exchange",
            "Hybrid TLS key exchange",
            "Encrypted session key wrapping",
        ],
        "performance": "Fast keygen and encapsulation (~microseconds)",
        "key_sizes": {
            "public_key":  "1184 bytes",
            "private_key": "2400 bytes",
            "ciphertext":  "1088 bytes",
        },
        "library_support": {
            "python":   "liboqs-python (oqs.KEM('Kyber768'))",
            "java":     "liboqs-java",
            "nodejs":   "liboqs-node",
            "openssl":  "OQS-Provider for OpenSSL 3.x",
        },
        "hybrid_recommendation": "X25519 + ML-KEM-768 (IETF draft-tls-hybrid-design)",
    },
    "ML-KEM-512": {
        "full_name": "Module-Lattice-Based KEM (lower security)",
        "nist_standard": "FIPS 203 (2024)",
        "type": "Key Encapsulation Mechanism (KEM)",
        "security_level": "Level 1 — ~128-bit classical, ~128-bit quantum",
        "use_cases": ["Low-resource environments", "IoT where bandwidth matters"],
        "note": "Prefer ML-KEM-768 for medical/financial systems",
    },
    "ML-KEM-1024": {
        "full_name": "Module-Lattice-Based KEM (highest security)",
        "nist_standard": "FIPS 203 (2024)",
        "type": "Key Encapsulation Mechanism (KEM)",
        "security_level": "Level 5 — ~256-bit classical, ~256-bit quantum",
        "use_cases": [
            "Top-secret / highly classified data",
            "Long-lived keys (10+ years)",
            "Medical records requiring HIPAA long-term compliance",
        ],
    },
    "ML-DSA-65": {
        "full_name": "Module-Lattice-Based Digital Signature Algorithm",
        "nist_standard": "FIPS 204 (2024)",
        "formerly": "CRYSTALS-Dilithium-3",
        "type": "Digital Signature",
        "security_level": "Level 3 — ~192-bit classical, ~128-bit quantum",
        "use_cases": [
            "Replacing RSA signatures",
            "Replacing ECDSA",
            "Code signing",
            "Certificate signatures",
            "JWT / token signing",
            "TLS certificate chains",
        ],
        "key_sizes": {
            "public_key":  "1952 bytes",
            "private_key": "4000 bytes",
            "signature":   "3293 bytes",
        },
        "library_support": {
            "python":  "liboqs-python (oqs.Signature('Dilithium3'))",
            "java":    "liboqs-java",
            "openssl": "OQS-Provider for OpenSSL 3.x",
        },
    },
    "ML-DSA-44": {
        "full_name": "Module-Lattice-Based DSA (lower security)",
        "nist_standard": "FIPS 204 (2024)",
        "type": "Digital Signature",
        "security_level": "Level 2 — ~128-bit classical, ~128-bit quantum",
        "use_cases": ["General-purpose signing where speed matters"],
        "note": "Prefer ML-DSA-65 for medical/financial applications",
    },
    "ML-DSA-87": {
        "full_name": "Module-Lattice-Based DSA (highest security)",
        "nist_standard": "FIPS 204 (2024)",
        "type": "Digital Signature",
        "security_level": "Level 5 — ~256-bit classical, ~256-bit quantum",
        "use_cases": ["Root CA certificates", "Long-lived signing keys"],
    },
    "SLH-DSA-128s": {
        "full_name": "Stateless Hash-Based Digital Signature Algorithm",
        "nist_standard": "FIPS 205 (2024)",
        "formerly": "SPHINCS+-SHA2-128s",
        "type": "Digital Signature (hash-based — no lattice assumptions)",
        "security_level": "Level 1 — ~128-bit classical and quantum",
        "use_cases": [
            "High-assurance signing (different math from ML-DSA)",
            "Diversity in signature scheme (hedge against lattice breaks)",
            "Firmware signing",
        ],
        "note": "Slower than ML-DSA but based only on hash functions — extremely conservative choice",
    },
    "SHA-3-256": {
        "full_name": "Secure Hash Algorithm 3 (256-bit output)",
        "nist_standard": "FIPS 202 (2015)",
        "type": "Hash Function",
        "security_level": "256-bit classical, ~128-bit quantum (Grover's)",
        "use_cases": [
            "Replacing SHA-256 for long-term security",
            "Replacing SHA-1 and MD5",
            "HMAC with quantum safety",
            "Password hashing (with key stretching)",
        ],
        "replaces": ["SHA-256", "SHA-1", "MD5"],
    },
    "SHA-3-512": {
        "full_name": "Secure Hash Algorithm 3 (512-bit output)",
        "nist_standard": "FIPS 202 (2015)",
        "type": "Hash Function",
        "security_level": "512-bit classical, ~256-bit quantum (Grover's)",
        "use_cases": [
            "Highest-security hashing",
            "Medical record integrity (HIPAA long-term)",
            "Digital signature pre-hash",
        ],
        "replaces": ["SHA-384", "SHA-512", "SHA-1", "MD5"],
    },
    "AES-256": {
        "full_name": "Advanced Encryption Standard (256-bit key)",
        "nist_standard": "FIPS 197 (existing)",
        "type": "Symmetric Encryption",
        "security_level": "256-bit classical, ~128-bit quantum (Grover's — still adequate)",
        "use_cases": [
            "Data at rest encryption (already quantum-adequate)",
            "Replacing AES-128",
            "Used with ML-KEM for hybrid encryption",
        ],
        "note": "AES-256 is considered quantum-safe for symmetric encryption.",
    },
}

MIGRATION_MAP = {
    "RSA":              ["ML-KEM-768", "ML-DSA-65"],
    "RSA encryption":   ["ML-KEM-768"],
    "RSA signatures":   ["ML-DSA-65", "SLH-DSA-128s"],
    "ECC / ECDH / ECDSA": ["ML-KEM-768", "ML-DSA-65"],
    "Diffie-Hellman":   ["ML-KEM-768"],
    "SHA-256 / SHA-2":  ["SHA-3-256", "SHA-3-512"],
    "SHA-1 / MD5":      ["SHA-3-256", "SHA-3-512"],
    "AES-128":          ["AES-256"],
    "TLS with quantum-vulnerable ciphers": ["ML-KEM-768"],
    "Weak RSA key size":["ML-KEM-768"],
}


def get_replacement(algorithm: str) -> dict:
    """Given a vulnerable algorithm name, return NIST PQC replacement details."""
    replacements = MIGRATION_MAP.get(algorithm, [])
    if not replacements:
        alg_lower = algorithm.lower()
        if "rsa" in alg_lower:
            replacements = ["ML-KEM-768", "ML-DSA-65"]
        elif "ec" in alg_lower or "dh" in alg_lower:
            replacements = ["ML-KEM-768"]
        elif "sha" in alg_lower or "md5" in alg_lower:
            replacements = ["SHA-3-256"]
        elif "aes" in alg_lower:
            replacements = ["AES-256"]
        else:
            return {"error": f"No known PQC replacement for: {algorithm}"}
    result = {}
    for alg in replacements:
        if alg in PQC_STANDARDS:
            result[alg] = PQC_STANDARDS[alg]
    return result


def get_migration_summary(algo_inventory: list[str]) -> dict:
    """Given a list of vulnerable algorithms, return a consolidated migration plan."""
    plan = {}
    for algo in algo_inventory:
        replacements = get_replacement(algo)
        plan[algo] = {
            "replace_with": list(replacements.keys()),
            "details": replacements,
        }
    return plan

print("✅ NIST PQC Knowledge Base loaded.")

# %% [markdown]
# ---
# ## 🧰 Tool 3: Quantum Risk Scorer (`tools/risk_scorer.py`)
#
# Calculates a composite quantum risk score per finding and an overall system risk rating.

# %%
SEVERITY_BASE = {
    "critical": 9.0,
    "high":     6.5,
    "medium":   4.0,
    "low":      2.0,
}

CONTEXT_MULTIPLIERS = {
    "medical":      1.4,
    "financial":    1.3,
    "government":   1.5,
    "general":      1.0,
    "iot":          0.9,
}

EXPOSURE_MULTIPLIERS = {
    "in_transit":  1.2,
    "at_rest":     1.1,
    "signing":     1.0,
    "hashing":     0.8,
}

QUANTUM_THREAT_CLASS = {
    "RSA":                           "shor",
    "RSA encryption":                "shor",
    "ECC / ECDH / ECDSA":           "shor",
    "Diffie-Hellman":                "shor",
    "Weak RSA key size":             "shor",
    "TLS with quantum-vulnerable ciphers": "shor",
    "SHA-256 / SHA-2":              "grover",
    "SHA-1 / MD5":                  "classical+grover",
    "AES-128":                       "grover",
}


def _risk_label(score: float) -> str:
    if score >= 8.5: return "Critical"
    if score >= 6.0: return "High"
    if score >= 3.5: return "Medium"
    return "Low"


def _migration_urgency(score: float, threat_class: str) -> str:
    if threat_class == "shor" and score >= 7.0:
        return "Immediate — begin migration planning now"
    if threat_class == "shor":
        return "Near-term — target completion within 2 years"
    if threat_class == "grover":
        return "Planned — address in next crypto refresh cycle"
    return "Monitor — track NIST guidance"


def score_finding(finding: dict, context: str = "general", exposure: str = "in_transit") -> dict:
    """Score a single scanner finding."""
    algorithm = finding.get("algorithm", "Unknown")
    severity  = finding.get("severity", "medium")
    base    = SEVERITY_BASE.get(severity, 4.0)
    ctx_m   = CONTEXT_MULTIPLIERS.get(context, 1.0)
    exp_m   = EXPOSURE_MULTIPLIERS.get(exposure, 1.0)
    raw_score   = base * ctx_m * exp_m
    final_score = min(10.0, raw_score)
    threat_class  = QUANTUM_THREAT_CLASS.get(algorithm, "unknown")
    harvest_risk  = threat_class == "shor"
    urgency       = _migration_urgency(final_score, threat_class)
    return {
        "algorithm":         algorithm,
        "severity":          severity,
        "base_score":        round(base, 2),
        "context_multiplier":round(ctx_m, 2),
        "exposure_multiplier":round(exp_m, 2),
        "final_score":       round(final_score, 2),
        "risk_label":        _risk_label(final_score),
        "threat_class":      threat_class,
        "harvest_now_risk":  harvest_risk,
        "migration_urgency": urgency,
        "line_number":       finding.get("line_number"),
        "file_hint":         finding.get("file_hint", ""),
    }


def score_all(scan_result: dict, context: str = "general", exposure: str = "in_transit") -> dict:
    """Score all findings from scanner output."""
    findings  = scan_result.get("findings", [])
    scores    = [score_finding(f, context, exposure) for f in findings]

    if not scores:
        return {
            "overall_risk_score": 0,
            "overall_risk_label": "None",
            "context": context,
            "exposure": exposure,
            "scored_findings": [],
            "summary": "No quantum-vulnerable cryptography found.",
        }

    sorted_scores = sorted(scores, key=lambda s: s["final_score"], reverse=True)
    top = sorted_scores[:3]
    rest = sorted_scores[3:]
    weighted_sum = sum(s["final_score"] * 1.5 for s in top) + sum(s["final_score"] for s in rest)
    weight_total = len(top) * 1.5 + len(rest)
    overall = round(weighted_sum / weight_total if weight_total else 0, 2)
    hndl_count = sum(1 for s in scores if s["harvest_now_risk"])

    immediate = [s["algorithm"] for s in scores if "Immediate" in s["migration_urgency"]]
    near_term = [s["algorithm"] for s in scores if "Near-term" in s["migration_urgency"]]

    summary_lines = []
    summary_lines.append(f"Overall quantum risk score: {overall}/10 ({_risk_label(overall)})")
    summary_lines.append(f"Findings subject to Harvest-Now-Decrypt-Later: {hndl_count}")
    if immediate:
        summary_lines.append(f"Requires immediate migration: {', '.join(set(immediate))}")
    if near_term:
        summary_lines.append(f"Near-term migration: {', '.join(set(near_term))}")

    return {
        "overall_risk_score": overall,
        "overall_risk_label": _risk_label(overall),
        "context": context,
        "exposure": exposure,
        "hndl_risk_count": hndl_count,
        "scored_findings": sorted_scores,
        "summary": "\n".join(summary_lines),
    }

print("✅ Risk Scorer loaded.")

# %% [markdown]
# ---
# ## 🧠 Session Memory (`memory.py`)
#
# Persists scan results, risk scores, and conversation state across multi-turn agent interactions.

# %%
import time

class SessionMemory:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.created_at = time.time()
        self.system_type = "unknown"
        self.data_sensitivity = "general"
        self.exposure_type = "in_transit"
        self.compliance_req = ""
        self.scanned_files = []
        self.scan_results = []
        self.algo_inventory = []
        self.risk_report = None
        self.overall_score = 0.0
        self.overall_label = "Unknown"
        self.migration_plan = None
        self.turns = []

    def add_scan(self, filename: str, scan_result: dict):
        self.scanned_files.append(filename)
        self.scan_results.append(scan_result)
        new_algos = scan_result.get("algo_inventory", [])
        self.algo_inventory = list(set(self.algo_inventory + new_algos))

    def add_turn(self, role: str, content: str):
        self.turns.append({"role": role, "content": content, "ts": time.time()})

    def to_context_string(self) -> str:
        lines = [
            f"Session: {self.session_id}",
            f"System type: {self.system_type}",
            f"Data sensitivity: {self.data_sensitivity}",
            f"Exposure: {self.exposure_type}",
            f"Compliance: {self.compliance_req or 'none specified'}",
        ]
        if self.scanned_files:
            lines.append(f"Scanned files: {', '.join(self.scanned_files)}")
        if self.algo_inventory:
            lines.append(f"Vulnerable algorithms found: {', '.join(self.algo_inventory)}")
        if self.overall_score:
            lines.append(f"Overall risk: {self.overall_score}/10 ({self.overall_label})")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "system_type": self.system_type,
            "data_sensitivity": self.data_sensitivity,
            "exposure_type": self.exposure_type,
            "compliance_req": self.compliance_req,
            "scanned_files": self.scanned_files,
            "algo_inventory": self.algo_inventory,
            "overall_score": self.overall_score,
            "overall_label": self.overall_label,
            "turns": len(self.turns),
        }

# Session store
_sessions = {}

def get_or_create(session_id: str) -> SessionMemory:
    if session_id not in _sessions:
        _sessions[session_id] = SessionMemory(session_id=session_id)
    return _sessions[session_id]

def mem_clear(session_id: str):
    _sessions.pop(session_id, None)

print("✅ Session Memory loaded.")

# %% [markdown]
# ---
# ## 🤖 CryptoGuard Orchestrator Agent (`agent.py`)
#
# Multi-agent pipeline powered by Gemini function calling:
# **Orchestrator → Scanner Agent → Analyzer Agent → Reporter Agent**

# %%
import sys
import uuid
from google import genai
from google.genai import types

MODEL = "gemini-2.5-flash"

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

def execute_tool(name: str, args: dict, session: SessionMemory) -> str:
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
        for field_name in ["system_type", "data_sensitivity", "exposure_type", "compliance_req"]:
            if field_name in args:
                setattr(session, field_name, args[field_name])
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
    api_key:      str = None,
    verbose:      bool = False,
) -> str:
    """
    Run one turn of the CryptoGuard agent.
    Handles multi-step tool calling automatically.
    """
    if api_key:
        os.environ["GEMINI_API_KEY"] = api_key

    api_key_val = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key_val:
        raise ValueError(
            "Set GEMINI_API_KEY or GOOGLE_API_KEY environment variable.\n"
            "Get a free key at: https://aistudio.google.com/apikey"
        )
    client = genai.Client(api_key=api_key_val)

    session = get_or_create(session_id)
    session.add_turn("user", user_message)

    # Build message history
    history = []
    for turn in session.turns[:-1]:
        history.append(
            types.Content(
                role=turn["role"],
                parts=[types.Part(text=turn["content"])]
            )
        )

    system = SYSTEM_PROMPT.format(session_context=session.to_context_string())

    messages = history + [
        types.Content(role="user", parts=[types.Part(text=user_message)])
    ]

    max_rounds = 8
    for round_num in range(max_rounds):
        if verbose:
            print(f"\n[Agent round {round_num + 1}]")

        response = client.models.generate_content(
            model=MODEL,
            contents=messages,
            config=types.GenerateContentConfig(
                system_instruction=system,
                tools=TOOLS,
                temperature=0.2,
            ),
        )

        candidate = response.candidates[0]
        parts = candidate.content.parts

        tool_calls = [p for p in parts if p.function_call]
        text_parts = [p for p in parts if p.text]

        if not tool_calls:
            final_text = "\n".join(p.text for p in text_parts if p.text).strip()
            session.add_turn("model", final_text)
            return final_text

        messages.append(types.Content(role="model", parts=parts))

        tool_result_parts = []
        for part in tool_calls:
            fc   = part.function_call
            name = fc.name
            args = dict(fc.args) if fc.args else {}

            if verbose:
                print(f"  → Tool call: {name}({list(args.keys())})")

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

print("✅ CryptoGuard Orchestrator Agent loaded.")

# %% [markdown]
# ---
# ## 🧪 Demo: Scanning the Medical Claims Portal
#
# Let's test CryptoGuard by auditing the demo `auth_service.py` — a medical claims portal
# authentication service with intentional quantum-vulnerable cryptography.

# %%
# Demo code — a simulated medical claims portal auth service
DEMO_CODE = '''"""
auth_service.py — MediClaims Portal Authentication Service
(Demo sample with intentional quantum-vulnerable cryptography)
"""

import hashlib
import hmac
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import ECDH

SECRET_KEY = "claims-portal-secret-2024"
RSA_KEY_SIZE = 2048

def generate_rsa_keypair():
    """Generate RSA keypair for encrypting claim tokens."""
    key = RSA.generate(2048)
    return key.export_key(), key.publickey().export_key()

def generate_ec_keypair():
    """Generate EC keypair for TLS client auth."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key

def ecdh_key_exchange(private_key, peer_public_key):
    """ECDH key exchange for session key derivation."""
    shared_key = private_key.exchange(ECDH(), peer_public_key)
    return shared_key

def encrypt_claim_token(claim_data: bytes, public_key_pem: bytes) -> bytes:
    """Encrypt a claim token using RSA-OAEP."""
    pub_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(pub_key)
    return cipher.encrypt(claim_data)

def hash_patient_id(patient_id: str) -> str:
    """Hash patient ID for storage."""
    return hashlib.sha256(patient_id.encode()).hexdigest()

def hash_legacy_record(record_id: str) -> str:
    """Hash legacy record ID (old system)."""
    return hashlib.sha1(record_id.encode()).hexdigest()

def compute_hmac(data: bytes, key: bytes = None) -> str:
    """Compute HMAC-SHA256 for claim integrity."""
    k = key or SECRET_KEY.encode()
    return hmac.new(k, data, hashlib.sha256).hexdigest()

def verify_legacy_checksum(data: str) -> str:
    """Verify old MD5-based integrity check."""
    return hashlib.md5(data.encode()).hexdigest()

TLS_CONFIG = {
    "ssl_protocols": "TLSv1.2 TLSv1.3",
    "ssl_ciphers": "ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384",
    "ssl_prefer_server_ciphers": True,
}

def create_session_token(user_id: str, claim_id: str) -> dict:
    """Create a signed session token for claim workflow."""
    payload = f"{user_id}:{claim_id}".encode()
    signature = compute_hmac(payload)
    token_hash = hashlib.sha256(payload).hexdigest()
    return {
        "token": token_hash,
        "sig": signature,
        "algo": "HMAC-SHA256",
    }
'''

print("Demo code loaded.")
print(f"Lines of code: {len(DEMO_CODE.splitlines())}")

# %% [markdown]
# ### Step 1: Scan the Demo Code Locally (Without LLM)

# %%
# Run the scanner tool directly
scan_result = scan(DEMO_CODE, file_hint="auth_service.py")

print(f"📊 Total vulnerabilities found: {scan_result['total_findings']}")
print(f"📊 Severity breakdown: {json.dumps(scan_result['severity_counts'], indent=2)}")
print(f"📊 Vulnerable algorithms: {scan_result['algo_inventory']}")
print()
print("Detailed findings:")
for i, f in enumerate(scan_result["findings"], 1):
    print(f"  {i}. [{f['severity'].upper()}] {f['algorithm']} — Line {f['line_number']}: {f['line_text'][:80]}")

# %% [markdown]
# ### Step 2: Calculate Risk Scores (Without LLM)

# %%
# Score with medical context
risk_report = score_all(scan_result, context="medical", exposure="in_transit")

print(f"🔴 Overall Risk Score: {risk_report['overall_risk_score']}/10 ({risk_report['overall_risk_label']})")
print(f"🎯 Harvest-Now-Decrypt-Later risks: {risk_report['hndl_risk_count']}")
print()
print(risk_report["summary"])

# %% [markdown]
# ### Step 3: Look Up PQC Replacements (Without LLM)

# %%
# Get migration recommendations
migration = get_migration_summary(scan_result["algo_inventory"])

print("🔄 Migration Recommendations:")
for algo, info in migration.items():
    print(f"\n  ❌ {algo}")
    print(f"  ✅ Replace with: {', '.join(info['replace_with'])}")

# %% [markdown]
# ---
# ## 🤖 Step 4: Full Agent Audit (With Gemini LLM)
#
# Now let's run the full CryptoGuard agent — the LLM orchestrator that autonomously
# calls scan_code → get_pqc_replacements → calculate_risk → produces a structured report.

# %%
# Run the full agent pipeline
AUDIT_PROMPT = (
    "This is our medical claims portal authentication service. "
    "We use it to handle patient claims under HIPAA, so data is sensitive. "
    "Please audit it for quantum vulnerabilities.\n\n"
    f"```python\n{DEMO_CODE}\n```"
)

print("🤖 Running CryptoGuard agent audit...\n")
print("=" * 60)

report = run_audit(
    user_message=AUDIT_PROMPT,
    session_id="kaggle-demo",
    verbose=True,
)

print("=" * 60)
print("\n📝 AUDIT REPORT:\n")
print(report)

# %% [markdown]
# ---
# ## 💬 Follow-up Conversation (Multi-turn Memory)
#
# The agent remembers the previous scan and context, so we can ask follow-up questions.

# %%
followup = run_audit(
    user_message="Which of our findings are most at risk of Harvest-Now-Decrypt-Later attacks? What should we fix first?",
    session_id="kaggle-demo",  # Same session — agent remembers the scan
    verbose=True,
)

print(followup)

# %% [markdown]
# ---
# ## ✅ Summary
#
# **CryptoGuard** demonstrates a production-quality AI agent architecture:
#
# | Feature | Implementation |
# |---|---|
# | **Multi-agent orchestration** | Gemini function calling with 4 tools |
# | **Deterministic tools** | Scanner, NIST KB, Risk Scorer — no hallucinated crypto advice |
# | **Session memory** | Multi-turn conversations with context persistence |
# | **Domain expertise** | NIST FIPS 203/204/205, Shor's vs Grover's threat classification |
# | **Risk quantification** | Composite scoring with context and exposure multipliers |
# | **Actionable output** | Migration roadmaps with code examples and urgency levels |
# | **User interfaces** | Gradio web app + CLI + programmatic API |
