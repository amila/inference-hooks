"""
Exfiltration checks for the Inference hooks server.

Two kinds of leak:
  1. Sensitive data leaving (members' PII, secrets, real member IDs, decoy records)
     - in prompts/attachments/tool results  (prompt frames)
     - in tool-call arguments               (tool_call frames)
  2. Instructions leaking (system prompts, skills)
     - canary strings planted in your own instructions
     - prompts that ask the model to dump its instructions

Every detector returns Finding objects. A finding's action is "deny" or "flag"
(flag = log it and mark the session as holding sensitive data, but allow).
Matched values are never returned or logged in clear; only masked previews.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlparse

import yaml


@dataclass
class Finding:
    detector: str     # e.g. "ca_sin", "secret:aws_access_key", "canary"
    action: str       # "deny" or "flag"
    preview: str      # masked, safe to log/show
    reason: str       # short human description


def mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 6:
        return "*" * len(v)
    return f"{v[:2]}{'*' * min(len(v) - 4, 12)}{v[-2:]}"


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# ---------------------------------------------------------------------------
# Built-in detectors
# ---------------------------------------------------------------------------
SIN_FORMATTED = re.compile(r"(?<!\d)(\d{3})[ -](\d{3})[ -](\d{3})(?!\d)")
SIN_BARE = re.compile(r"(?<!\d)(\d{9})(?!\d)")
SIN_CONTEXT = re.compile(
    r"\b(sin|s\.i\.n\.|social insurance|nas|assurance sociale)\b", re.IGNORECASE
)
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
CA_BANK = re.compile(r"(?<!\d)\d{5}[- ]\d{3}[- ]\d{7,12}(?!\d)")  # transit-institution-account

SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "anthropic_key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    "openai_key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "azure_storage_key": re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}"),
    "azure_sas": re.compile(r"[?&]sig=[A-Za-z0-9%+/=]{30,}"),
    "connection_string_password": re.compile(r"(?i)\b(?:password|pwd)\s*=\s*[^;\s'\"]{8,}"),
    "generic_assignment": re.compile(
        r"(?i)\b(?:api[_-]?key|secret|client[_-]?secret|access[_-]?token|auth[_-]?token)\b"
        r"\s*[:=]\s*['\"]?([A-Za-z0-9/+_\-]{20,})"
    ),
}

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
URL = re.compile(r"\bhttps?://[^\s\"'<>)\]]+", re.IGNORECASE)
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
HEX_BLOB = re.compile(r"\b[0-9a-fA-F]{128,}\b")


def find_sins(text: str) -> list[str]:
    hits = [("".join(m.groups())) for m in SIN_FORMATTED.finditer(text)]
    for m in SIN_BARE.finditer(text):
        # Bare 9-digit numbers are common; require a SIN keyword nearby.
        window = text[max(0, m.start() - 60): m.end() + 20]
        if SIN_CONTEXT.search(window):
            hits.append(m.group(1))
    return [h for h in hits if h[0] not in "08" and luhn_ok(h)]


def find_cards(text: str) -> list[str]:
    out = []
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and digits[0] in "3456" and luhn_ok(digits):
            out.append(digits)
    return out


# ---------------------------------------------------------------------------
# Session store: remembers which sessions have seen sensitive data.
# In-memory by default; set REDIS_URL when running more than one replica.
# ---------------------------------------------------------------------------
class SessionStore:
    def __init__(self, ttl_seconds: int = 86400):
        self.ttl = ttl_seconds
        self._redis = None
        url = os.environ.get("REDIS_URL")
        if url:
            import redis  # pip install redis

            self._redis = redis.Redis.from_url(url)
        self._mem: dict[str, float] = {}
        self._lock = threading.Lock()

    def mark_sensitive(self, session_id: str | None) -> None:
        if not session_id:
            return
        if self._redis:
            self._redis.setex(f"ih:sensitive:{session_id}", self.ttl, "1")
            return
        with self._lock:
            self._mem[session_id] = time.time() + self.ttl

    def is_sensitive(self, session_id: str | None) -> bool:
        if not session_id:
            return False
        if self._redis:
            return bool(self._redis.exists(f"ih:sensitive:{session_id}"))
        with self._lock:
            exp = self._mem.get(session_id)
            if exp and exp > time.time():
                return True
            self._mem.pop(session_id, None)
            return False


# ---------------------------------------------------------------------------
# Policy-driven scanner
# ---------------------------------------------------------------------------
class ExfilScanner:
    def __init__(self, policy_path: str):
        with open(policy_path, encoding="utf-8") as f:
            self.p = yaml.safe_load(f)
        d = self.p.get("detectors", {})
        self.actions = {k: v.get("action", "deny") for k, v in d.items() if v.get("enabled", True)}

        self.canaries = [c for c in self.p.get("canaries", []) if c]
        self.decoys = [c for c in self.p.get("decoys", []) if c]
        self.extraction = [re.compile(r, re.IGNORECASE) for r in self.p.get("extraction_patterns", [])]
        self.labels = [re.compile(r, re.IGNORECASE) for r in self.p.get("classification_labels", [])]

        mid = self.p.get("member_ids", {}) or {}
        self.member_id_re = re.compile(mid["pattern"]) if mid.get("pattern") else None
        self.member_salt = os.environ.get(mid.get("salt_env", "MEMBER_ID_SALT"), "")
        self.member_hashes: set[str] = set()
        if mid.get("hash_file") and os.path.exists(mid["hash_file"]):
            with open(mid["hash_file"], encoding="utf-8") as f:
                self.member_hashes = {ln.strip().lower() for ln in f if ln.strip()}

        tc = self.p.get("tool_calls", {}) or {}
        self.deny_tools = [re.compile(r, re.IGNORECASE) for r in tc.get("deny_tools", [])]
        self.allowed_email_domains = [x.lower() for x in tc.get("allowed_email_domains", [])]
        self.allowed_hosts = [x.lower() for x in tc.get("allowed_hosts", [])]
        self.block_encoded = tc.get("block_encoded_blobs", True)
        self.sensitive_session_blocks_external = tc.get("sensitive_session_blocks_external", True)

        self.presidio = None
        if (self.p.get("presidio") or {}).get("enabled"):
            self.presidio = _PresidioAdapter(self.p["presidio"])

        self.sessions = SessionStore(int(self.p.get("session_ttl_seconds", 86400)))

    # ---- helpers -----------------------------------------------------------
    def _on(self, name: str) -> bool:
        return name in self.actions

    def _hash_member(self, value: str) -> str:
        return hashlib.sha256((self.member_salt + value).encode()).hexdigest()

    def _host_allowed(self, host: str) -> bool:
        host = host.lower().split(":")[0]
        return any(host == h or host.endswith("." + h) for h in self.allowed_hosts)

    def _domain_allowed(self, domain: str) -> bool:
        domain = domain.lower()
        return any(domain == d or domain.endswith("." + d) for d in self.allowed_email_domains)

    # ---- data checks shared by prompts and tool calls -----------------------
    def scan_text(self, text: str) -> list[Finding]:
        f: list[Finding] = []
        if self._on("canary"):
            for c in self.canaries:
                if c in text:
                    f.append(Finding("canary", self.actions["canary"], mask(c),
                                     "content from protected instructions"))
        if self._on("decoy"):
            for c in self.decoys:
                if c in text:
                    f.append(Finding("decoy", self.actions["decoy"], mask(c),
                                     "a decoy record that no legitimate task uses"))
        if self._on("ca_sin"):
            f += [Finding("ca_sin", self.actions["ca_sin"], mask(s), "a Social Insurance Number")
                  for s in find_sins(text)]
        if self._on("credit_card"):
            f += [Finding("credit_card", self.actions["credit_card"], mask(c), "a payment card number")
                  for c in find_cards(text)]
        if self._on("ca_bank_account"):
            f += [Finding("ca_bank_account", self.actions["ca_bank_account"], mask(m.group(0)),
                          "Canadian bank account details") for m in CA_BANK.finditer(text)]
        if self._on("secrets"):
            for name, rx in SECRET_PATTERNS.items():
                for m in rx.finditer(text):
                    f.append(Finding(f"secret:{name}", self.actions["secrets"], mask(m.group(0)),
                                     "a credential or secret"))
        if self._on("member_id") and self.member_id_re and self.member_hashes:
            for m in self.member_id_re.finditer(text):
                if self._hash_member(m.group(0)) in self.member_hashes:
                    f.append(Finding("member_id", self.actions["member_id"], mask(m.group(0)),
                                     "a real member identifier"))
        if self._on("classification_label"):
            for rx in self.labels:
                m = rx.search(text)
                if m:
                    f.append(Finding("classification_label", self.actions["classification_label"],
                                     m.group(0), "a document marked as restricted"))
        if self.presidio and self._on("presidio"):
            f += self.presidio.scan(text, self.actions["presidio"])
        return f

    # ---- prompt frames ---------------------------------------------------------
    def scan_prompt(self, texts: list[str], session_id: str | None) -> list[Finding]:
        findings: list[Finding] = []
        for t in texts:
            findings += self.scan_text(t)
            if self._on("instruction_extraction"):
                for rx in self.extraction:
                    if rx.search(t):
                        findings.append(Finding("instruction_extraction",
                                                self.actions["instruction_extraction"],
                                                rx.pattern[:40], "a request to reveal system instructions"))
                        break
        if findings:
            self.sessions.mark_sensitive(session_id)
        return findings

    # ---- tool_call frames ------------------------------------------------------
    def scan_tool_call(self, name: str, args, session_id: str | None) -> list[Finding]:
        findings: list[Finding] = []
        blob = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)

        for rx in self.deny_tools:
            if rx.search(name or ""):
                findings.append(Finding("tool_denied", "deny", name, "a tool that isn't permitted"))
                return findings

        findings += self.scan_text(blob)  # data leaving through arguments

        # Email recipients outside approved domains
        ext_domains = sorted({m.group(1).lower() for m in EMAIL.finditer(blob)
                              if self.allowed_email_domains and not self._domain_allowed(m.group(1))})
        if ext_domains and self._on("external_email"):
            findings.append(Finding("external_email", self.actions["external_email"],
                                    ", ".join(ext_domains)[:120],
                                    "an email address outside approved domains"))

        # URLs outside approved hosts (web browsing is normal, so this is usually "flag")
        ext_hosts = sorted({(urlparse(m.group(0)).hostname or "").lower() for m in URL.finditer(blob)})
        ext_hosts = [h for h in ext_hosts if h and self.allowed_hosts and not self._host_allowed(h)]
        if ext_hosts and self._on("external_url"):
            findings.append(Finding("external_url", self.actions["external_url"],
                                    ", ".join(ext_hosts)[:120],
                                    "a web address outside approved hosts"))

        if self.block_encoded and (BASE64_BLOB.search(blob) or HEX_BLOB.search(blob)):
            findings.append(Finding("encoded_blob", "deny", "[encoded data]",
                                    "a large encoded payload in tool arguments"))

        # Read-then-send: once a session has seen sensitive data, nothing leaves the org.
        if ((ext_domains or ext_hosts) and self.sensitive_session_blocks_external
                and self.sessions.is_sensitive(session_id)):
            findings.append(Finding("sensitive_session_egress", "deny", "[session]",
                                    "an attempt to send data outside the organization after "
                                    "sensitive data appeared in this conversation"))

        # Sensitive data seen in a tool call also marks the session.
        if any(x.detector not in ("external_url", "external_email") for x in findings):
            self.sessions.mark_sensitive(session_id)
        return findings


class _PresidioAdapter:
    """Optional NER-based PII detection (names, addresses, phone numbers)."""

    def __init__(self, cfg: dict):
        from presidio_analyzer import AnalyzerEngine  # pip install presidio-analyzer + spaCy model

        self.engine = AnalyzerEngine()
        self.entities = cfg.get("entities") or None
        self.min_score = float(cfg.get("min_score", 0.6))
        self.language = cfg.get("language", "en")

    def scan(self, text: str, action: str) -> list[Finding]:
        results = self.engine.analyze(text=text[:200_000], entities=self.entities, language=self.language)
        return [Finding(f"presidio:{r.entity_type}", action, mask(text[r.start:r.end]),
                        f"personal data ({r.entity_type})")
                for r in results if r.score >= self.min_score]
