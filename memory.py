"""
memory.py — CryptoGuard Session Context Store

Persists scan results, risk scores, and conversation state
across multi-turn agent interactions.
"""

from dataclasses import dataclass, field
from typing import Optional
import json
import time


@dataclass
class SessionMemory:
    session_id:       str
    created_at:       float          = field(default_factory=time.time)
    # User context (gathered via clarifying questions)
    system_type:      str            = "unknown"   # web_app, embedded, cloud, etc.
    data_sensitivity: str            = "general"   # medical, financial, government, general
    exposure_type:    str            = "in_transit"
    compliance_req:   str            = ""          # HIPAA, PCI-DSS, FIPS, etc.
    # Scan state
    scanned_files:    list           = field(default_factory=list)
    scan_results:     list           = field(default_factory=list)
    algo_inventory:   list           = field(default_factory=list)
    # Risk state
    risk_report:      Optional[dict] = None
    overall_score:    float          = 0.0
    overall_label:    str            = "Unknown"
    # Migration plan (produced by reporter)
    migration_plan:   Optional[dict] = None
    # Conversation turns
    turns:            list           = field(default_factory=list)

    def add_scan(self, filename: str, scan_result: dict):
        self.scanned_files.append(filename)
        self.scan_results.append(scan_result)
        # Merge algo inventories (deduplicated)
        new_algos = scan_result.get("algo_inventory", [])
        self.algo_inventory = list(set(self.algo_inventory + new_algos))

    def add_turn(self, role: str, content: str):
        self.turns.append({"role": role, "content": content, "ts": time.time()})

    def to_context_string(self) -> str:
        """Return a compact context summary for injecting into the agent prompt."""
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
            "session_id":       self.session_id,
            "system_type":      self.system_type,
            "data_sensitivity": self.data_sensitivity,
            "exposure_type":    self.exposure_type,
            "compliance_req":   self.compliance_req,
            "scanned_files":    self.scanned_files,
            "algo_inventory":   self.algo_inventory,
            "overall_score":    self.overall_score,
            "overall_label":    self.overall_label,
            "turns":            len(self.turns),
        }


# ── Simple in-process store ────────────────────────────────────────────────────
# In Kaggle: this lives in RAM for the session. For production, swap to SQLite.

_sessions: dict[str, SessionMemory] = {}


def get_or_create(session_id: str) -> SessionMemory:
    if session_id not in _sessions:
        _sessions[session_id] = SessionMemory(session_id=session_id)
    return _sessions[session_id]


def get(session_id: str) -> Optional[SessionMemory]:
    return _sessions.get(session_id)


def clear(session_id: str):
    _sessions.pop(session_id, None)
