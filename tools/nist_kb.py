"""
nist_kb.py — NIST Post-Quantum Cryptography Knowledge Base

Maps vulnerable classical algorithms to NIST-standardised PQC replacements.
References: NIST FIPS 203, 204, 205 (2024) and NIST SP 800-208.
"""

# ── NIST PQC Algorithm Database ───────────────────────────────────────────────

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


# ── Migration mapping ─────────────────────────────────────────────────────────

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


# ── Tool functions ────────────────────────────────────────────────────────────

def get_replacement(algorithm: str) -> dict:
    """
    Given a vulnerable algorithm name, return NIST PQC replacement details.
    Called by the Analyzer agent.
    """
    replacements = MIGRATION_MAP.get(algorithm, [])
    if not replacements:
        # Fuzzy fallback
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


def get_algorithm_info(pqc_name: str) -> dict:
    """Return full details for a named PQC algorithm."""
    return PQC_STANDARDS.get(pqc_name, {"error": f"Unknown PQC algorithm: {pqc_name}"})


def list_all_standards() -> list[str]:
    """Return names of all NIST-standardised PQC algorithms in the KB."""
    return list(PQC_STANDARDS.keys())


def get_migration_summary(algo_inventory: list[str]) -> dict:
    """
    Given a list of vulnerable algorithms found by the scanner,
    return a consolidated migration plan.
    """
    plan = {}
    for algo in algo_inventory:
        replacements = get_replacement(algo)
        plan[algo] = {
            "replace_with": list(replacements.keys()),
            "details": replacements,
        }
    return plan


# ── Quick test ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import json
    test_algos = ["RSA", "ECC / ECDH / ECDSA", "SHA-256 / SHA-2", "SHA-1 / MD5"]
    summary = get_migration_summary(test_algos)
    print(json.dumps(summary, indent=2))
