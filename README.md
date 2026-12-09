# Claude Inference Hooks Security Server

A self-hosted **AI security server** for Claude Enterprise [Inference hooks](https://platform.claude.com/docs/en/manage-claude/inference-hooks).
Before Claude processes a prompt (or runs a tool), Anthropic sends the conversation to this server, which returns
`allow` or `deny`.

It checks for:

| Risk | How |
|---|---|
| **Prompt injection / jailbreaks** | Meta's Llama Prompt Guard 2 (86M) classifier, run locally on CPU |
| **Sensitive data leaving** (prompts, attachments, tool results, tool-call arguments) | Pattern + checksum detectors: Canadian SINs, payment cards, bank accounts, secrets/API keys; hashed exact-match on real member IDs; decoy records; optional Presidio NER |
| **Data sent out by agents** | Tool-call checks: banned tools, email to non-approved domains, large encoded payloads, and "read-then-send" (no external destinations once a conversation has seen sensitive data) |
| **Instructions leaking** | Canary strings planted in your system prompts/skills; requests to reveal system instructions (EN/FR) |

> **Scope.** Inference hooks only cover **Claude Enterprise** traffic that goes through Anthropic (claude.ai, Claude Desktop/mobile, Cowork, Claude Code, Claude for M365, Claude in Chrome).
> They do **not** see traffic sent through our own LLM gateway (Databricks/LiteLLM), Amazon Bedrock, Google Cloud, or the Claude API.
> Hooks see prompts, tool calls and tool results — **not model responses or system prompts**, and they can only allow or deny (no redaction).

---

## Contents

```
server.py         HTTP server, signature verification, Prompt Guard 2, verdict logic
dlp.py            Exfiltration detectors, tool-call checks, session store
policy.yaml       All rules and thresholds (edit this, not the code)
test_server.py    End-to-end tests (uses a stub classifier; no model download)
Dockerfile        CPU-only image with the model baked in
```

## How a request flows

```
Claude Enterprise ──signed POST──► Ingress (public HTTPS, Anthropic IPs only)
                                        │
                                        ▼
                              hook server (this project)
                              1. verify Standard Webhooks signature
                              2. prompt event  → Prompt Guard 2 + data/canary checks
                                 tool_call event → tool-call + data/canary checks
                                 other events  → allow
                              3. return {"action": "allow"} or {"action": "deny", ...}
                                        │
                                        └──► Redis (optional: shared session memory)
```

- Only the **newest turn** is scanned by default (latest user message + tool results since Claude's last reply), to stay within the timeout. Set `PG_SCAN_SCOPE=all` to scan the full transcript every time.
- If the server errors, it returns HTTP 500 and **Claude applies the org's failure-handling setting** (fail open or fail closed).
- Deny messages name the category (e.g. "a Social Insurance Number in tool 'create_ticket'") but never include the matched value. Each deny has a `reference_id` that also appears in Claude's Activity Feed and in our logs.

---

## Prerequisites

| Need | Notes |
|---|---|
| Claude Enterprise org | Inference hooks are Enterprise-only |
| Owner / Primary owner in claude.ai | Required to configure hooks (`organization:manage`) |
| Hugging Face account | Accept the **Llama 4 Community License** on [`meta-llama/Llama-Prompt-Guard-2-86M`](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) (gated). Get legal sign-off on the license first. |
| Container registry + AKS | Image is CPU-only; no GPU needed |
| **Public** HTTPS endpoint | Anthropic requires a publicly routable `https://` URL on port 443, publicly trusted certificate, no redirects. Private IPs and tunnels (ngrok etc.) are refused. |
| Redis (optional) | Only needed when running more than one replica — see [Session memory](#session-memory-redis) |

---

## Setup

### 1. Run the tests locally

```bash
pip install pyyaml
python test_server.py          # expect 25/25 passed
```

### 2. Edit `policy.yaml`

Replace every placeholder:

| Key | Set to |
|---|---|
| `canaries` | One unique made-up string per system prompt / skill / project instruction you own. Paste the same string into that prompt. |
| `decoys` | Fake member IDs, emails and credentials you plant in real systems (DBs, config repos). |
| `member_ids.pattern` | Regex for our real member ID format. |
| `tool_calls.allowed_email_domains` | Our email domains. |
| `tool_calls.allowed_hosts` | Hosts agents may send data to without being flagged. |
| `tool_calls.deny_tools` | Regexes for tool names that are never allowed. |
| `classification_labels` | Our document-classification markings. |

Each detector has `action: deny` (block) or `action: flag` (allow, log, and mark the conversation as sensitive).

### 3. Build the member ID hash list (optional but recommended)

Exact-match on real member IDs without storing them in clear:

```bash
export MEMBER_ID_SALT="$(openssl rand -hex 32)"     # store in Key Vault; never commit
python - <<'EOF' < member_ids.txt > member_id_hashes.txt
import hashlib, os, sys
salt = os.environ["MEMBER_ID_SALT"]
for line in sys.stdin:
    if line.strip():
        print(hashlib.sha256((salt + line.strip()).encode()).hexdigest())
EOF
```

Delete `member_ids.txt` after. Refresh the hash file on a schedule (e.g. nightly job).

### 4. Build the image

```bash
export HF_TOKEN=hf_...   # token for an account that accepted the Llama 4 license
docker build --secret id=hf_token,env=HF_TOKEN -t <registry>/claude-hook:1.0.0 .
docker push <registry>/claude-hook:1.0.0
```

The model is baked into the image, so pods never download anything at runtime (`HF_HUB_OFFLINE=1`).

### 5. Deploy to AKS

Secrets (from Key Vault via CSI driver or `kubectl create secret`):

```bash
kubectl create secret generic claude-hook \
  --from-literal=HOOK_SECRET='whsec_PLACEHOLDER' \
  --from-literal=MEMBER_ID_SALT="$MEMBER_ID_SALT"
kubectl create secret generic claude-hook-hashes --from-file=member_id_hashes.txt
```

> `HOOK_SECRET` is generated in step 6. Deploy with a placeholder, then update and restart.

Example manifest:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: { name: claude-hook }
spec:
  replicas: 2                      # >1 replica needs REDIS_URL
  selector: { matchLabels: { app: claude-hook } }
  template:
    metadata: { labels: { app: claude-hook } }
    spec:
      containers:
        - name: hook
          image: <registry>/claude-hook:1.0.0
          ports: [{ containerPort: 8000 }]
          envFrom: [{ secretRef: { name: claude-hook } }]
          env:
            - { name: PG_THRESHOLD, value: "0.80" }
            - { name: PG_SCAN_SCOPE, value: "latest" }
            - { name: REDIS_URL, value: "rediss://:<password>@<name>.redis.cache.windows.net:6380/0" }
          volumeMounts:
            - { name: hashes, mountPath: /app/member_id_hashes.txt, subPath: member_id_hashes.txt, readOnly: true }
          resources:
            requests: { cpu: "2", memory: "3Gi" }
            limits:   { cpu: "4", memory: "4Gi" }
          readinessProbe: { httpGet: { path: /readyz, port: 8000 }, initialDelaySeconds: 20 }
          livenessProbe:  { httpGet: { path: /healthz, port: 8000 }, initialDelaySeconds: 30 }
      volumes:
        - name: hashes
          secret: { secretName: claude-hook-hashes }
---
apiVersion: v1
kind: Service
metadata: { name: claude-hook }
spec:
  selector: { app: claude-hook }
  ports: [{ port: 80, targetPort: 8000 }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: claude-hook
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "160.79.106.0/24"   # Anthropic's sending range
    nginx.ingress.kubernetes.io/proxy-body-size: "64m"                      # frames can be up to 64 MiB
    nginx.ingress.kubernetes.io/proxy-read-timeout: "15"
    cert-manager.io/cluster-issuer: letsencrypt                             # or our public CA
spec:
  ingressClassName: nginx
  tls: [{ hosts: [ai-hooks.example-pension.ca], secretName: claude-hook-tls }]
  rules:
    - host: ai-hooks.example-pension.ca
      http:
        paths:
          - { path: /, pathType: Prefix, backend: { service: { name: claude-hook, port: { number: 80 } } } }
```

Ingress requirements (any controller, including App Gateway / Front Door):
- **Allow only `160.79.106.0/24`** (Anthropic's sending range). This doesn't replace signature verification.
- **Raise the request body limit to 64 MiB** — nginx defaults to 1 MB, and a rejected body counts as a hook failure.
- **No redirects** (no HTTP→HTTPS redirect on the configured URL path; configure the `https://` URL directly).

### 6. Connect Claude (Owner / Primary owner)

1. claude.ai → **Organization settings → Data and privacy → Inference hooks** → turn on **Allow for your organization**.
2. Open the Inference hooks settings page → set the endpoint URL to `https://ai-hooks.example-pension.ca/`.
3. **Generate a signing secret**, copy the `whsec_...` value, update the `claude-hook` secret, and restart the pods:
   ```bash
   kubectl create secret generic claude-hook --dry-run=client -o yaml \
     --from-literal=HOOK_SECRET='whsec_...' --from-literal=MEMBER_ID_SALT="$MEMBER_ID_SALT" | kubectl apply -f -
   kubectl rollout restart deploy/claude-hook
   ```
4. Click **Test connection** — it should report an allow verdict.
5. Turn on **Validate tool calls** (needed for the tool-call checks).
6. Set **Verdict timeout** (default 5 s) and **Failure handling** (block vs allow). Decide this deliberately; see [Failure handling](#failure-handling).
7. Start in **shadow mode** (next section).

---

## Rollout

1. **Shadow mode (2–4 weeks).** Claude sends traffic but doesn't enforce verdicts. Review our logs for `DENY` and `FLAG` lines:
   - False positives → adjust regexes, actions (`deny` ↔ `flag`), or `PG_THRESHOLD`.
   - Confirm real request field names match what `dlp.py`/`server.py` expect (see [Known limitations](#known-limitations)).
2. **Partial rollout.** Use Claude's rollout percentage and role exclusions to enforce for a pilot group.
3. **Full enforcement.**

Tuning tips:
- `PG_THRESHOLD` (default 0.80): raise if Prompt Guard flags normal security discussions; lower to catch more.
- Move noisy detectors to `flag` first; promote to `deny` once quiet.

---

## Configuration reference

| Env var | Default | Purpose |
|---|---|---|
| `HOOK_SECRET` | — (required) | `whsec_...` signing secret. During rotation set `old,new` (comma-separated). |
| `PG_MODEL` | `/model` in image | Prompt Guard model path or HF id |
| `PG_THRESHOLD` | `0.80` | Malicious score that triggers deny |
| `PG_SCAN_SCOPE` | `latest` | `latest` = newest turn only; `all` = full transcript |
| `TORCH_THREADS` | CPU count | Threads for model inference |
| `POLICY_FILE` | `policy.yaml` | Policy path |
| `MEMBER_ID_SALT` | — | Salt for member ID hashes |
| `REDIS_URL` | unset | Shared session memory (needed for >1 replica) |
| `PORT` | `8000` | Listen port |
| `MAX_BODY_BYTES` | 64 MiB | Max request size |

---

## Session memory (Redis)

Only the **read-then-send** rule needs it: once a conversation has seen sensitive data, tool calls to external
destinations are blocked. A prompt event and a later tool-call event may hit different pods, so with more than one
replica they need shared memory.

- Stores only `ih:sensitive:<session_id> = 1` with a 24-hour TTL — no prompt content or matched values.
- Options: Azure Cache for Redis with `REDIS_URL`; or one replica without Redis (memory lost on restart);
  or disable the rule with `tool_calls.sensitive_session_blocks_external: false`.

---

## Operations

**Logs** (stdout, JSON-friendly one-liners — ship to our SIEM):

```
DENY type=prompt request_id=... session=... reasons=[...] ref=prompt:3f9a...
FLAG type=tool_call request_id=... session=... detector=member_id value=M1******78
ALLOW type=prompt request_id=... pg_score=0.012 flags=0
```

Match a user's denial to our logs using the `reference_id` shown in Claude's Activity Feed.

**Health:** `GET /healthz`, `GET /readyz`.

**Secret rotation:** generate a new secret in Claude, set `HOOK_SECRET=old,new`, restart, then remove the old one
after a few minutes (old-secret requests can arrive for about a minute).

**Failure handling:** Claude's setting decides what happens if this server is down, slow, or returns non-200.
Sustained failures trip Claude's circuit breaker and the setting applies to everything until we recover.
- *Fail closed* (block): safest for data, but an outage blocks all Claude use.
- *Fail open* (allow): keeps Claude available, but prompts go unchecked during outages.
Run ≥2 replicas, monitor latency, and alert on 5xx before choosing fail closed.

**Performance:** Prompt Guard 2 on CPU takes roughly tens to hundreds of ms per 512-token window depending on cores.
Benchmark on our node size before enforcing; keep `PG_SCAN_SCOPE=latest`; scale replicas rather than adding GPUs.

**Upgrades:** pin image tags and Python package versions; rebuild and rerun `test_server.py` for every change.

---

## Known limitations

- **Untested with real traffic.** Tests use a stub classifier and synthetic requests built from Anthropic's docs.
  Before enforcing: run the real model and confirm field names (`messages`, `content` blocks, `tool_use.name/input`,
  `session_id`) against real requests in shadow mode.
- **No response checking.** Hooks don't see model output; instruction leaks in answers can only be caught afterwards
  (Compliance API search for canaries) or on our own gateway path.
- **No redaction.** The protocol only allows/denies.
- **Pattern detectors are not exhaustive.** Names and addresses need Presidio (`presidio.enabled: true`, adds spaCy
  model to the image). Prompt Guard 2 catches explicit override attempts, not cleverly reworded ones, and doesn't
  judge harmful content — add a content-safety model (e.g. Llama Guard 4 or Azure AI Content Safety) if required.
- **File events** (`Check files`) and unknown event types are allowed.
- Some claude.ai built-in tools are not sent as `tool_call` events; voice mode is only partly covered.

## References

- Inference hooks overview — https://platform.claude.com/docs/en/manage-claude/inference-hooks
- Configure Inference hooks — https://platform.claude.com/docs/en/manage-claude/inference-hooks-configuration
- Develop an integration (protocol, signatures, sample servers) — https://platform.claude.com/docs/en/manage-claude/inference-hooks-endpoint
- Llama Prompt Guard 2 — https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M
- Standard Webhooks — https://www.standardwebhooks.com
