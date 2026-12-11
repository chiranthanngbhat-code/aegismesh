# AegisMesh — Zero-Trust AI Agent Firewall & Cryptographic Merkle Audit Ledger

**AegisMesh** is a zero-dependency, full-stack AI Security Control Plane built in Python and SQLite. It sits inline between autonomous AI agents and their external tools (SQL databases, HTTP clients, email/payout APIs, RAG document pipelines), inspecting every prompt and tool invocation through a **4-layer security engine**, gating high-blast-radius actions via a **Human-in-the-Loop (HITL) state machine**, and sealing every decision into a **SHA-256 hash-chained & binary Merkle-root audit ledger**.

---

## Key Capabilities & Engineering Architecture

1. **L1 — Obfuscation Normalization & Recursive Decoder (`backend/security_engine.py`)**
   - Strips invisible zero-width Unicode characters (`U+200B`, `U+200C`, `U+200D`, `U+FEFF`, `U+2060`).
   - Maps Cyrillic homoglyph lookalikes back to ASCII to defeat mixed-script filter bypasses.
   - Recursively decodes embedded **Base64** and **`\xHH` Hex** payloads (depth 2) and re-scans decoded instructions.
2. **L2 — Structural Threat Rules + TF-IDF Cosine Semantic Matcher (`backend/security_engine.py`)**
   - Detects direct prompt injection, indirect RAG document poisoning (`<!-- hidden -->`, `<|im_start|>`), destructive SQL, command injection, path traversal, and cloud metadata SSRF (`169.254.169.254`).
   - Builds an in-memory **TF-IDF + L2-normalized Cosine Similarity Index** over attack signatures stored in SQLite (with unigram stopword filtering + adjacent bigrams) that hot-reloads whenever new signatures are added.
3. **L3 — Luhn-Validated DLP & PII/Secret Redaction (`backend/security_engine.py`)**
   - Validates payment card numbers using the real **Luhn checksum algorithm** before masking (`[REDACTED:CARD_****0366]`), avoiding false positives on regular IDs.
   - Redacts AWS keys (`AKIA...`), JWTs, GitHub PATs, API secret keys, PEM private keys, SSNs, and email addresses in-flight.
4. **L4 — Capability RBAC, Blast-Radius Budgets & HITL Governance (`backend/policy_engine.py`)**
   - Enforces per-agent allowed-tool capability lists and cumulative per-session risk budgets.
   - Evaluates priority-ordered declarative policies (`ALLOW`, `REDACT_AND_ALLOW`, `REQUIRE_HITL`, `BLOCK`).
   - Routes `REQUIRE_HITL` actions to an interactive approval queue where security officers approve or reject with signed justification.
5. **Cryptographic Hash-Chain & Binary Merkle Ledger (`backend/crypto_ledger.py`)**
   - Every firewall decision, HITL resolution, policy edit, and signature addition is serialized deterministically (`canonical_json`), hashed via SHA-256, linked to `prev_hash`, and rolled into a **binary Merkle root**.
   - Includes a real-time integrity verifier plus an **Insider Tamper Simulation & Restore** feature for live security demonstrations.
6. **Zero-CDN Control Plane UI + SSE Live Stream (`frontend/`, `backend/server.py`)**
   - Threaded Python REST API + **Server-Sent Events (SSE)** pushing real-time inspection updates to the browser.
   - 100% offline-safe UI (no external CDNs or Node build steps required) with Obsidian Dark / Porcelain Light themes.

---

## Quickstart

```powershell
python app.py
```

- Opens the web console automatically at `http://127.0.0.1:8080` (use `--no-browser` or `--port <N>` if desired).
- Database is stored automatically at `data/aegismesh.db` (SQLite WAL mode with foreign keys enabled).

## Running Automated Tests

```powershell
python -m unittest discover -s tests -v
```
