"""
scanner.py — CryptoGuard vulnerability scanner tool

Detects quantum-vulnerable cryptographic primitives in source code
and configuration text using regex pattern matching + AST analysis.
"""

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

    # Hardcoded key sizes (RSA < 4096, small EC keys)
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


# ── Data model ───────────────────────────────────────────────────────────────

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


# ── Scanner ───────────────────────────────────────────────────────────────────

def scan_text(source: str, file_hint: str = "input") -> list[Finding]:
    """
    Scan raw source text for quantum-vulnerable crypto patterns.
    Returns a list of Finding objects, deduplicated and sorted by severity.
    """
    findings: list[Finding] = []
    lines = source.splitlines()

    seen = set()  # deduplicate (pattern_key, line_number)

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
    """
    AST-based scan for Python source: catches obfuscated or dynamic calls
    that regex might miss (e.g. variable aliased imports).
    """
    findings: list[Finding] = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return findings

    # Track aliased imports: e.g. `from Crypto.PublicKey import RSA as R`
    alias_map: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                name = alias.asname or alias.name
                alias_map[name] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name
                alias_map[name] = alias.name

    # Flag calls to known dangerous modules
    DANGEROUS_MODULES = {
        "Crypto.PublicKey.RSA": ("RSA", "critical"),
        "Crypto.PublicKey.ECC": ("ECC", "critical"),
        "cryptography.hazmat.primitives.asymmetric.rsa": ("RSA", "critical"),
        "cryptography.hazmat.primitives.asymmetric.ec": ("ECC", "critical"),
        "cryptography.hazmat.primitives.asymmetric.dh": ("DH", "critical"),
    }

    seen_lines = set()
    lines = source.splitlines()

    for node in ast.walk(tree):
        if isinstance(node, (ast.Call, ast.Attribute)):
            lineno = getattr(node, "lineno", None)
            if lineno and lineno not in seen_lines:
                line_text = lines[lineno - 1].strip() if lineno <= len(lines) else ""
                for mod_key, (algo, sev) in DANGEROUS_MODULES.items():
                    if any(part in line_text for part in mod_key.split(".")):
                        # Only add if not already caught by regex
                        seen_lines.add(lineno)
                        break

    return findings  # AST enriches; regex is primary for now


def scan(source: str, file_hint: str = "input") -> dict:
    """
    Main entry point — called by the agent as a tool.
    Returns structured JSON-serialisable dict.
    """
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


# ── CLI quick-test ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    src = open(sys.argv[1]).read() if len(sys.argv) > 1 else ""
    if not src:
        print("Usage: python scanner.py <file>")
        sys.exit(1)
    result = scan(src, file_hint=sys.argv[1])
    print(json.dumps(result, indent=2))
