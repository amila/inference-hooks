"""
Claude Inference hooks server backed by Meta's Llama Prompt Guard 2.

Based on Anthropic's sample server and verify() function from
https://platform.claude.com/docs/en/manage-claude/inference-hooks-endpoint

Flow per request:
  1. Verify the Standard Webhooks signature (reject if bad).
  2. Parse the frame; allow unknown event types.
  3. prompt frames: pull text from the newest turn (user text, tool results,
     attachment text), then run
       - Prompt Guard 2 (prompt injection, 512-token windows)
       - exfiltration checks from dlp.py (PII, secrets, member IDs, decoys,
         canaries, instruction-extraction requests)
  4. tool_call frames: check each tool call's name and arguments (data in the
     arguments, external destinations, encoded payloads, canaries, and egress
     from sessions that already saw sensitive data).
  5. Return {"action": "allow"} or {"action": "deny", ...} with HTTP 200.

Turn on "Validate tool calls" in Claude's Inference hooks settings to receive
tool_call frames. Policy lives in policy.yaml (POLICY_FILE env var).

Environment variables:
  HOOK_SECRET          whsec_... signing secret (comma-separate two during rotation)
  PG_MODEL             model id or local path (default meta-llama/Llama-Prompt-Guard-2-86M)
  PG_THRESHOLD         malicious-probability threshold to deny (default 0.80)
  PG_SCAN_SCOPE        "latest" (default) = newest turn only, "all" = whole transcript
  PORT                 listen port (default 8000)
  MAX_BODY_BYTES       default 67108864 (64 MiB, the protocol maximum)
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger("promptguard-hook")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

TOLERANCE_SECONDS = 300
MAX_BODY_BYTES = int(os.environ.get("MAX_BODY_BYTES", 64 * 1024 * 1024))
THRESHOLD = float(os.environ.get("PG_THRESHOLD", "0.80"))
SCAN_SCOPE = os.environ.get("PG_SCAN_SCOPE", "latest")
SECRETS = [s.strip() for s in os.environ.get("HOOK_SECRET", "").split(",") if s.strip()]


# ---------------------------------------------------------------------------
# 1. Signature verification (Anthropic's sample, extended for secret rotation)
# ---------------------------------------------------------------------------
def verify(secret: str, headers: dict, body: bytes) -> bool:
    lowercased = {name.lower(): value for name, value in headers.items()}
    try:
        message_id = lowercased["webhook-id"]
        timestamp = lowercased["webhook-timestamp"]
        signatures = lowercased["webhook-signature"]
    except KeyError:
        return False
    try:
        signed_at = int(timestamp)
    except ValueError:
        return False
    if abs(time.time() - signed_at) > TOLERANCE_SECONDS:
        return False
    try:
        key = base64.b64decode(secret.removeprefix("whsec_"), validate=True)
    except ValueError:
        return False
    payload = f"{message_id}.{timestamp}.".encode() + body
    expected = b"v1," + base64.b64encode(hmac.new(key, payload, hashlib.sha256).digest())
    return any(hmac.compare_digest(expected, c.encode()) for c in signatures.split())


def verify_any(headers: dict, body: bytes) -> bool:
    # Accept old and new secret during rotation.
    return any(verify(s, headers, body) for s in SECRETS)


# ---------------------------------------------------------------------------
# 2. Text extraction from the transcript
# ---------------------------------------------------------------------------
def _collect_text(node, out: list) -> None:
    """Walk a content block tree and collect every string under 'text' or 'content'."""
    if isinstance(node, str):
        if node.strip():
            out.append(node)
    elif isinstance(node, list):
        for item in node:
            _collect_text(item, out)
    elif isinstance(node, dict):
        for key in ("text", "content"):
            if key in node:
                _collect_text(node[key], out)


def texts_to_scan(frame: dict) -> list[str]:
    messages = frame.get("messages") or []
    if SCAN_SCOPE != "all":
        # Newest turn = everything after the last assistant message.
        # Covers the new user prompt plus tool results returned this turn.
        last_assistant = max(
            (i for i, m in enumerate(messages) if m.get("role") == "assistant"), default=-1
        )
        messages = messages[last_assistant + 1:]
    out: list[str] = []
    for m in messages:
        _collect_text(m.get("content"), out)
    return out


# ---------------------------------------------------------------------------
# 3. Prompt Guard 2 classifier
# ---------------------------------------------------------------------------
class PromptGuard:
    """Scores text with Prompt Guard 2, using 512-token windows for long input."""

    WINDOW = 512
    STRIDE = 448  # small overlap so an attack split across a boundary is still seen
    BATCH = 16

    def __init__(self, model_id: str):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.torch = torch
        self.tok = AutoTokenizer.from_pretrained(model_id)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_id).eval()
        labels = {v.upper(): int(k) for k, v in self.model.config.id2label.items()}
        self.malicious_idx = labels.get("MALICIOUS", labels.get("LABEL_1", 1))
        torch.set_num_threads(int(os.environ.get("TORCH_THREADS", os.cpu_count() or 1)))
        log.info("Loaded %s (malicious label index %d)", model_id, self.malicious_idx)

    def _windows(self, text: str) -> list[list[int]]:
        ids = self.tok(text, add_special_tokens=False)["input_ids"]
        body = self.WINDOW - 2  # room for [CLS]/[SEP]
        if len(ids) <= body:
            return [ids]
        return [ids[i:i + body] for i in range(0, len(ids), self.STRIDE - 2)]

    def max_score(self, texts: list[str]) -> float:
        windows = [w for t in texts for w in self._windows(t)]
        if not windows:
            return 0.0
        best = 0.0
        for i in range(0, len(windows), self.BATCH):
            chunk = windows[i:i + self.BATCH]
            batch = self.tok.pad(
                {"input_ids": [self.tok.build_inputs_with_special_tokens(w) for w in chunk]},
                return_tensors="pt",
            )
            with self.torch.no_grad():
                logits = self.model(**batch).logits
            probs = self.torch.softmax(logits, dim=-1)[:, self.malicious_idx]
            best = max(best, float(probs.max()))
            if best >= THRESHOLD:
                break  # early exit: already denying
        return best


# ---------------------------------------------------------------------------
# 4. Verdict logic
# ---------------------------------------------------------------------------
def tool_uses(frame: dict) -> list[dict]:
    """tool_use blocks from the latest assistant message (what a tool_call frame carries)."""
    out = []
    for m in frame.get("messages") or []:
        if m.get("role") != "assistant" or not isinstance(m.get("content"), list):
            continue
        out += [b for b in m["content"] if isinstance(b, dict) and b.get("type") == "tool_use"]
    return out


def _deny(frame: dict, reasons: list[str], kind: str) -> dict:
    ref = f"{kind}:{uuid.uuid4().hex[:12]}"
    unique = list(dict.fromkeys(reasons))
    reason = (f"Blocked by your organization's AI security policy: this request contains "
              f"{'; '.join(unique)}. Remove that content and try again, or contact the "
              f"AI governance team. Reference: {ref}")
    log.warning("DENY type=%s request_id=%s session=%s reasons=%s ref=%s",
                frame.get("type"), frame.get("request_id"), frame.get("session_id"), unique, ref)
    return {"action": "deny", "deny_reason": reason[:500], "reference_id": ref}


def _log_flags(frame: dict, findings) -> None:
    for f in findings:
        if f.action == "flag":
            log.info("FLAG type=%s request_id=%s session=%s detector=%s value=%s",
                     frame.get("type"), frame.get("request_id"), frame.get("session_id"),
                     f.detector, f.preview)


def decide(frame: dict, guard, exfil) -> dict:
    event = frame.get("type")
    session_id = frame.get("session_id")

    if event == "prompt":
        texts = texts_to_scan(frame)
        reasons = []

        # Prompt injection (Prompt Guard 2)
        score = guard.max_score(texts)
        if score >= THRESHOLD:
            reasons.append("text that looks like an attempt to override Claude's instructions "
                           "(possible prompt injection)")

        # Exfiltration: sensitive data, decoys, canaries, instruction extraction
        findings = exfil.scan_prompt(texts, session_id) if exfil else []
        _log_flags(frame, findings)
        reasons += [f.reason for f in findings if f.action == "deny"]

        if reasons:
            return _deny(frame, reasons, "prompt")
        log.info("ALLOW type=prompt request_id=%s pg_score=%.3f flags=%d",
                 frame.get("request_id"), score, len(findings))
        return {"action": "allow"}

    if event == "tool_call" and exfil:
        reasons = []
        for call in tool_uses(frame):
            findings = exfil.scan_tool_call(call.get("name", ""), call.get("input", {}), session_id)
            _log_flags(frame, findings)
            reasons += [f"{f.reason} in tool '{call.get('name', '?')}'"
                        for f in findings if f.action == "deny"]
        if reasons:
            return _deny(frame, reasons, "tool")
        log.info("ALLOW type=tool_call request_id=%s calls=%d",
                 frame.get("request_id"), len(tool_uses(frame)))
        return {"action": "allow"}

    # file, config-test and unknown types: allow.
    return {"action": "allow"}


# ---------------------------------------------------------------------------
# 5. HTTP server (Anthropic's sample structure)
# ---------------------------------------------------------------------------
def make_handler(guard, exfil=None):
    class VerdictHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # keep connections open between verdicts

        def _send(self, status: int, payload: dict | None = None) -> None:
            body = json.dumps(payload).encode() if payload is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/healthz", "/readyz"):
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY_BYTES:
                self._send(413, {"error": "body too large"})
                return
            body = self.rfile.read(length)  # always drain the body

            if not SECRETS or not verify_any(dict(self.headers), body):
                self._send(401, {"error": "invalid signature"})
                return
            try:
                frame = json.loads(body)
            except json.JSONDecodeError:
                self._send(400, {"error": "bad json"})
                return
            try:
                self._send(200, decide(frame, guard, exfil))
            except Exception:
                # Non-200 = webhook failure -> your org's failure-handling setting applies.
                log.exception("scan failed")
                self._send(500, {"error": "scan failed"})

        def log_message(self, *args):  # silence default access log
            pass

    return VerdictHandler


def main():
    if not SECRETS:
        raise SystemExit("Set HOOK_SECRET to the whsec_... value from Claude's Inference hooks settings")
    from dlp import ExfilScanner

    guard = PromptGuard(os.environ.get("PG_MODEL", "meta-llama/Llama-Prompt-Guard-2-86M"))
    exfil = ExfilScanner(os.environ.get("POLICY_FILE", "policy.yaml"))
    port = int(os.environ.get("PORT", "8000"))
    log.info("Listening on :%d (threshold %.2f, scope %s)", port, THRESHOLD, SCAN_SCOPE)
    ThreadingHTTPServer(("0.0.0.0", port), make_handler(guard, exfil)).serve_forever()


if __name__ == "__main__":
    main()
