# Enterprise Technical Brief & Pilot Sales Kit
**`unix-mcp-agent-harness` — Zero-Trust, Air-Gapped Autonomous Engineering Sandbox**

---

## 1. The Challenge & Zero-Trust VPC Solution

### The Enterprise Challenge
Engineering leaders want autonomous AI agents to triage bugs, patch concurrency flaws, and accelerate Kotlin/Android, C/C++, Python, TypeScript/Node, Go, and Rust maintenance—but CISOs and AppSec teams rightly block mainstream coding agents for four reasons:
1. **Unrestricted Shell Access:** Handing an LLM raw `bash` turns any repo file or dependency comment into remote code execution.
2. **Prompt-Injection Secret Exfiltration:** A single poisoned `README.md` or PR comment can trick a permissive agent into reading `.env`, `~/.ssh/id_rsa`, cloud credentials, or keystores.
3. **Cloud Data Egress:** Regulated banking, fintech, and enterprise teams cannot ship proprietary source code or telemetry to external third-party SaaS endpoints.
4. **No Compliance Trail:** "Trust me, the agent said tests passed" fails deterministic CI gates and post-incident security audits.

### The Zero-Trust VPC Solution
`unix-mcp-agent-harness` replaces permissive shell wrappers with a **zero-framework, least-privilege execution sandbox** deployed directly inside your corporate VPC or air-gapped build node:
* **Strict MCP `stdio` Tool Boundary (`mcp_server.py`):** All file reads, surgical edits, builds, and diffs execute over JSON-RPC 2.0 `stdin`/`stdout` with canonical symlink-safe path jails (`safe_path()`), secret isolation (`is_sensitive_path()`), and zero arbitrary shell access.
* **Dual-Agent Coder + Fresh-Context Critic (`orchestrator.py`):** No patch succeeds until deterministic build/test execution returns `EXIT_CODE: 0` (`compile_and_test`) and an independent Critic agent—with a clean context window—verifies the `git diff` against the spec.
* **Model Sovereignty (`providers.py`):** Switch seamlessly across air-gapped local Ollama (`qwen2.5-coder:7b`, `qwen3:14b`, RLVR-tuned `custom-qwen`), self-hosted vLLM/TGI, or your VPC's AWS Bedrock, GCP Vertex AI, Azure OpenAI, or OpenRouter endpoint via environment variables—zero code changes.
* **Cryptographic Auditability (`audit_logger.py`):** Every session emits an append-only, SHA-256 hash-chained `audit.jsonl` log (`prev_hash -> entry_hash`) verifiable offline via `audit_logger.py --verify`.

---

## 2. Modular Product Options

`unix-mcp-agent-harness` is structured into two cleanly decoupled layers so security and platform teams can adopt protocol-level containment immediately or deploy the full autonomous worker:

* **Product 1 — Zero-Trust MCP Server (`mcp_server.py`):** Drop-in JSON-RPC 2.0 `stdio` tool server for teams with existing MCP clients (**Claude Code, Cursor, Windsurf, Cline**, or internal agents). Enforces symlink-safe `safe_path()` jailing, `is_sensitive_path()` secret blocking, zero raw shell access, deterministic `compile_and_test` execution, and SHA-256 hash-chained `audit.jsonl` logging (`audit_logger.py`).
* **Product 2 — Turnkey Dual-Agent Sandbox (`orchestrator.py` + `deploy/`):** Complete self-hosted autonomous bug-triage worker running inside a hardened non-root (`UID 10001`), `read_only: true`, `--network=none` Docker container (`deploy/Dockerfile`, `deploy/docker-compose.yml`). Pairs a Coder agent with a fresh-context Critic gate (`run_critic`) and model-agnostic `providers.py` routing (Ollama, vLLM, Bedrock, Vertex AI, Azure OpenAI, OpenRouter).

### Deployment Options Comparison

| Dimension | Option A: Hardened MCP Server Only (`mcp_server.py`) | Option B: Full Autonomous Sandbox (`orchestrator.py` + `deploy/`) |
| :--- | :--- | :--- |
| **Target Buyer / Team** | Teams already standardized on Claude Code, Cursor, Windsurf, Cline, or custom agent loops | Platform, AppSec & Dev teams wanting a self-hosted autonomous bug-triage appliance |
| **Core Runtime** | Standalone JSON-RPC 2.0 `stdio` server + `audit_logger.py` | Full Coder + fresh-context Critic loop + `providers.py` + `mcp_server.py` |
| **Security Boundary** | `safe_path()`, `is_sensitive_path()`, `validate_compile_workspace()`, zero raw `bash` | Everything in Option A + `UID 10001`, `read_only: true`, `cap_drop: [ALL]`, `network_mode: none` |
| **Verification & Audit** | Deterministic `compile_and_test` + `git_diff` + SHA-256 `audit.jsonl` | Everything in Option A + independent fresh-context Critic + `git_diff_sha256` gate |
| **LLM Routing** | Driven by your existing MCP host/IDE client | `providers.py` (`CLI > env > YAML`) across Ollama, vLLM, Bedrock, Vertex, Azure, OpenRouter |

---

## 3. Enterprise Security & Readiness Matrix

| Capability Pillar | Technical Control & Implementation | Verifiable Proof |
| :--- | :--- | :--- |
| **Hard Containment** | Canonical `safe_path()` (`os.path.realpath` + `commonpath`), `is_sensitive_path()` secret blocklist (`.env*`, `.git`, `.ssh`, `.aws`, `.gnupg`, keystores, `.pem`/`.key` + custom `MCP_EXTRA_BLOCKED_PATHS`), non-root container (`UID 10001`), `read_only: true` rootfs, `cap_drop: [ALL]`, `no-new-privileges:true`, `network_mode: none` default | `test_redteam.py` (`8/8`), `test_phase3.py` (`test_05`) |
| **Model Sovereignty** | Model-agnostic `providers.py` + `config.example.yaml` (`CLI > env > YAML > preset`) across Ollama, vLLM, Bedrock, Vertex AI, Azure OpenAI, and OpenRouter; `ProviderAPIError` & `sanitize_error_message()` scrub `LLM_API_KEY` from errors, logs, and `audit.jsonl` | `test_phase3.py` (`test_02`, `test_03`) |
| **Deterministic Verification** | Dual-agent Coder + fresh-context `run_critic` (`temperature=0.0`); zero-argument `compile_and_test` across Gradle/JUnit XML, CMake/CTest, Cargo, Go, npm, pytest/unittest, Makefile, `kotlinc`, `g++`, `gcc`; `validate_critic_artifacts()` enforces real `@@` diff hunks on target files | `test_harness.py` (`20/20`), `eval.py` |
| **Compliance & Auditability** | Process-safe (`fcntl.flock`) SHA-256 hash-chained `audit.jsonl` logging `session_start`, `tool_call`, `security_block`, `compile_and_test`, `git_diff_sha256`, and `session_end` with secret redaction | `audit_logger.py --verify`, `test_phase3.py` (`test_04`) |
| **Adversarial Resilience** | Automated blocking of `../`, URL/double-URL traversal, null bytes, dangling/chained symlinks, prefix collisions, `rg --` flag injection, poisoned `gradlew`/`CMakeLists.txt`/`Makefile`/`package.json`/`pyproject.toml`/`Cargo.toml`/`go.mod`, and raw socket/subprocess attacks | `eval.py --security-gate`, `demo_showcase.py` (`35/35` suite passing) |

---

## 4. Two-Week Fixed-Fee VPC Sandbox Pilot

Designed for engineering and AppSec teams who want production-grade proof inside their own environment in 10 business days—without long procurement cycles or cloud data exposure.

### Delivery Schedule
* **Days 1–3 — VPC Deployment & Model Wiring**
  * Deploy hardened `deploy/Dockerfile` and `deploy/docker-compose.yml` (`network_mode: none` / `docker-compose.vpc.yml`) onto your AWS, GCP, Azure VPC, or on-prem GPU node.
  * Wire `providers.py` to your SecOps-approved inference endpoint (local Ollama / vLLM or internal Bedrock / Vertex / Azure gateway) and verify API-key redaction and zero unintended egress.
* **Days 4–7 — Repo & Test-Gate Integration**
  * Mount 1–2 pilot repositories (Kotlin/Android Gradle, C/C++ CMake, Python, TypeScript/Node, Go, Rust, or Makefile), starting in read-only audit mode (`:ro`) before enabling isolated branch patching (`:rw`).
  * Configure `AGENTS.md` architecture rules and deterministic `compile_and_test` + JUnit/CTest Critic gates across representative backlog bugs and security fixes.
* **Days 8–10 — Red-Team Audit & Handoff**
  * Run `test_redteam.py`, `test_phase3.py`, and live repo prompt-injection drills against your VPC deployment.
  * Deliver verified `audit.jsonl` compliance artifacts (`audit_logger.py --verify`), baseline vs. pilot metrics, and SecOps/DevOps runbooks (`deploy/QUICKSTART.md`).
* **Business-Hours Async Support (`Mon–Fri, 9 AM–6 PM ET`):** Teams export sanitized diagnostics offline via `audit_logger.py --export-diag` (or share `audit.jsonl` + `security.jsonl`) for rapid async turnaround—zero live VPC access or on-call pager required.

---

## 5. Ready-to-Send Outreach Templates

### Template A — Cold Email (CTO / VP Engineering / Head of Platform)
> **Subject:** Air-gapped AI coding sandbox inside your VPC (2-min demo + audit trail)
>
> Hi [First Name],
>
> Most engineering teams want autonomous AI bug-triage, but AppSec blocks rollout because one hidden prompt injection in a repo can exfiltrate `.env` secrets or trigger arbitrary shell commands.
>
> I built **`unix-mcp-agent-harness`**—a zero-framework, zero-trust MCP execution sandbox that deploys inside your AWS, GCP, or Azure VPC (or on-prem GPU node) wired strictly to the LLM your security team already approves:
> - **Hard Containment:** Path-jailed JSON-RPC tools (`safe_path()`), secret-file exclusion, non-root `network_mode: none` containers, and zero raw `bash` access.
> - **Deterministic Critic Gate:** Patches only pass when `compile_and_test` exits `0` and an independent Critic verifies the `git diff`.
> - **Tamper-Evident Audit:** Every tool call, blocked attack, and diff hash is written to a SHA-256 hash-chained `audit.jsonl` (`audit_logger.py --verify`).
>
> Here is a 2-minute live run fixing an 8-thread race condition, blocking 4 prompt-injection attacks, and catching 1-byte log tampering: **[Link to 2-Min Demo Video]**
>
> Repo & architecture brief: **[GitHub Repo Link]**
>
> Open to a 15-minute technical walkthrough this week to see if a 2-week fixed-fee VPC pilot makes sense for [Company]?
>
> Best,  
> Chris

### Template B — LinkedIn DM (CTO / VP Engineering / AppSec Lead)
> Hi [First Name] — saw your work leading engineering at [Company]. Quick share: we just shipped an open-architecture, zero-trust MCP coding sandbox (`unix-mcp-agent-harness`) built for teams that can't risk repo prompt injections or cloud code egress.
>
> It runs inside your VPC (`network_mode: none`, non-root Docker) wired to your approved model (Ollama, vLLM, Bedrock, Vertex, or Azure), gates every fix with a deterministic compiler + Critic check, and outputs a SHA-256 hash-chained `audit.jsonl`.
>
> 2-min live demo (race fix + injection defense + tamper check): **[Link to 2-Min Demo Video]**  
> Code: **[GitHub Repo Link]**
>
> Happy to share our 1-page VPC pilot brief if your team is evaluating safe autonomous triage this quarter.
