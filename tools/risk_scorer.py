"""
risk_scorer.py — CryptoGuard Quantum Risk Scorer

Calculates a composite quantum risk score per finding and
an overall system risk rating, factoring in:
  - Algorithm vulnerability class (Shor's vs Grover's)
  - Data sensitivity context (medical, financial, etc.)
  - Exposure type (at-rest, in-transit, signing)
  - Estimated quantum threat timeline
"""

from dataclasses import dataclass
from typing import Optional


# ── Scoring weights ───────────────────────────────────────────────────────────

# Base scores by severity
SEVERITY_BASE = {
    "critical": 9.0,   # Shor's — fully broken by CRQC
    "high":     6.5,   # Classically weak + Grover's
    "medium":   4.0,   # Grover's halving only
    "low":      2.0,
}

# Context multipliers — applied on top of base score
CONTEXT_MULTIPLIERS = {
    "medical":      1.4,   # HIPAA data — long retention, high breach cost
    "financial":    1.3,   # PCI-DSS, regulatory fines
    "government":   1.5,   # Classified / national security
    "general":      1.0,
    "iot":          0.9,   # Often lower sensitivity
}

# Exposure type multipliers
EXPOSURE_MULTIPLIERS = {
    "in_transit":  1.2,   # Harvest-now-decrypt-later most likely here
    "at_rest":     1.1,   # Long-lived encrypted data
    "signing":     1.0,   # Signature forgery risk
    "hashing":     0.8,   # Grover's only
}

# Quantum threat timeline (years to cryptographically-relevant quantum computer)
THREAT_TIMELINE_YEARS = {
    "optimistic":  10,
    "consensus":   15,
    "conservative":20,
}

# Algorithm quantum threat class
QUANTUM_THREAT_CLASS = {
    "RSA":                           "shor",   # Fully broken
    "RSA encryption":                "shor",
    "ECC / ECDH / ECDSA":           "shor",
    "Diffie-Hellman":                "shor",
    "Weak RSA key size":             "shor",
    "TLS with quantum-vulnerable ciphers": "shor",
    "SHA-256 / SHA-2":              "grover",  # Security halved
    "SHA-1 / MD5":                  "classical+grover",
    "AES-128":                       "grover",
}


# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class RiskScore:
    algorithm:        str
    severity:         str
    base_score:       float
    context_mult:     float
    exposure_mult:    float
    final_score:      float          # 0–10
    risk_label:       str            # Critical / High / Medium / Low
    threat_class:     str            # shor / grover / classical+grover
    harvest_risk:     bool           # Harvest-now-decrypt-later applicable?
    migration_urgency:str            # Immediate / Near-term / Planned
    line_number:      Optional[int]  = None
    file_hint:        str            = ""

    def to_dict(self):
        return {
            "algorithm":         self.algorithm,
            "severity":          self.severity,
            "base_score":        round(self.base_score, 2),
            "context_multiplier":round(self.context_mult, 2),
            "exposure_multiplier":round(self.exposure_mult, 2),
            "final_score":       round(self.final_score, 2),
            "risk_label":        self.risk_label,
            "threat_class":      self.threat_class,
            "harvest_now_risk":  self.harvest_risk,
            "migration_urgency": self.migration_urgency,
            "line_number":       self.line_number,
            "file_hint":         self.file_hint,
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


# ── Scorer ────────────────────────────────────────────────────────────────────

def score_finding(
    finding: dict,
    context: str = "general",
    exposure: str = "in_transit",
) -> RiskScore:
    """
    Score a single scanner finding.

    Args:
        finding:  A Finding dict from scanner.scan()
        context:  Data sensitivity — "medical", "financial", "government", "general", "iot"
        exposure: How the crypto is used — "in_transit", "at_rest", "signing", "hashing"
    """
    algorithm = finding.get("algorithm", "Unknown")
    severity  = finding.get("severity", "medium")

    base    = SEVERITY_BASE.get(severity, 4.0)
    ctx_m   = CONTEXT_MULTIPLIERS.get(context, 1.0)
    exp_m   = EXPOSURE_MULTIPLIERS.get(exposure, 1.0)

    raw_score   = base * ctx_m * exp_m
    final_score = min(10.0, raw_score)  # Cap at 10

    threat_class  = QUANTUM_THREAT_CLASS.get(algorithm, "unknown")
    harvest_risk  = threat_class == "shor"  # Only asymmetric crypto faces HNDL
    urgency       = _migration_urgency(final_score, threat_class)

    return RiskScore(
        algorithm         = algorithm,
        severity          = severity,
        base_score        = base,
        context_mult      = ctx_m,
        exposure_mult     = exp_m,
        final_score       = final_score,
        risk_label        = _risk_label(final_score),
        threat_class      = threat_class,
        harvest_risk      = harvest_risk,
        migration_urgency = urgency,
        line_number       = finding.get("line_number"),
        file_hint         = finding.get("file_hint", ""),
    )


def score_all(
    scan_result: dict,
    context: str = "general",
    exposure: str = "in_transit",
) -> dict:
    """
    Score all findings from scanner.scan() output.
    Returns a structured risk report dict.
    """
    findings  = scan_result.get("findings", [])
    scores    = [score_finding(f, context, exposure) for f in findings]

    if not scores:
        return {
            "overall_risk_score": 0,
            "overall_risk_label": "None",
            "context":            context,
            "exposure":           exposure,
            "scored_findings":    [],
            "summary":            "No quantum-vulnerable cryptography found.",
        }

    # Overall score = weighted average, top-3 findings dominate
    sorted_scores = sorted(scores, key=lambda s: s.final_score, reverse=True)
    top = sorted_scores[:3]
    rest = sorted_scores[3:]

    weighted_sum = sum(s.final_score * 1.5 for s in top) + sum(s.final_score for s in rest)
    weight_total = len(top) * 1.5 + len(rest)
    overall = round(weighted_sum / weight_total if weight_total else 0, 2)

    # Count harvest-now-decrypt-later risks
    hndl_count = sum(1 for s in scores if s.harvest_risk)

    # Unique urgency categories
    immediate = [s.algorithm for s in scores if "Immediate" in s.migration_urgency]
    near_term = [s.algorithm for s in scores if "Near-term" in s.migration_urgency]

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
        "context":            context,
        "exposure":           exposure,
        "hndl_risk_count":    hndl_count,
        "scored_findings":    [s.to_dict() for s in sorted_scores],
        "summary":            "\n".join(summary_lines),
    }


# ── Quick test ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import json, sys
    sys.path.insert(0, "..")
    from tools.scanner import scan

    src = open("demo_samples/auth_service.py").read()
    scan_result = scan(src, "auth_service.py")
    risk = score_all(scan_result, context="medical", exposure="in_transit")
    print(json.dumps({
        "overall_score": risk["overall_risk_score"],
        "overall_label": risk["overall_risk_label"],
        "hndl_count":    risk["hndl_risk_count"],
        "summary":       risk["summary"],
    }, indent=2))
