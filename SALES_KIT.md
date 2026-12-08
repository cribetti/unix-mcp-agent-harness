# Enterprise Technical Brief & Pilot Sales Kit
**`unix-mcp-agent-harness` — Audit-Grade, Container-Isolated Autonomous Engineering Sandbox**

---

## 1. The Challenge & Container-Isolated Solution

### The Enterprise Challenge
Engineering leaders want autonomous AI agents to triage bugs, fix concurrency issues, and accelerate Kotlin/Android, NDK/C++, Python, TypeScript/Node, Go, and Rust maintenance—but CISOs and AppSec teams block permissive coding agents for four reasons:
1. **Unrestricted Host Shell Access:** Handing an agent raw host `bash` turns any poisoned build script or code path into arbitrary host execution.
2. **Untrusted Repo Secret Exposure:** A poisoned `README.md` or injected tool call can try to read `.env`, `gradle.properties`, `local.properties`, `google-services.json`, `~/.ssh/id_rsa`, or signing keystores.
3. **Cloud Code Egress:** Regulated banking, mobile fintech, and defense teams cannot ship proprietary source code to external SaaS endpoints.
4. **No Cryptographic Compliance Trail:** Self-reported agent claims fail deterministic CI gates and post-incident AppSec audits.

### The Container-Isolated VPC Solution
`unix-mcp-agent-harness` replaces unconstrained host shells with **protocol-enforced MCP tool boundaries + ephemeral rootless `--network=none` container execution** inside your corporate VPC or on-prem build node:
* **Strict MCP `stdio` Tool Boundary & Rootless Build Sandbox (`mcp_server.py`):** File tools execute over JSON-RPC 2.0 `stdin`/`stdout` with canonical symlink-safe path jails (`safe_path()`), secret exclusions (`is_sensitive_path()`, Android keystores/`gradle.properties`/`local.properties`), and `--sandbox docker` running `compile_and_test` inside an ephemeral UID `10001`, `--read-only`, `cap_drop: [ALL]`, `--network=none` container.
* **Dual-Agent Coder + Fresh-Context Critic (`orchestrator.py`):** Patches only pass when deterministic build/test execution returns `EXIT_CODE: 0` (`compile_and_test`), an independent Critic verifies `git diff`, and `--worktree` isolates changes into a verified `.patch` artifact.
* **Model Sovereignty (`providers.py`):** Route inference to air-gapped Ollama, self-hosted vLLM/TGI, or your VPC's AWS Bedrock, GCP Vertex AI, Azure OpenAI, or OpenRouter endpoint via environment variables—zero code changes.
* **Keyed Compliance Auditability (`audit_logger.py`):** Every session emits a locked, SHA-256 (or HMAC-SHA256 with `AUDIT_HMAC_KEY`) hash-chained `audit.jsonl` verified offline via `audit_logger.py --verify`.

---

## 2. Modular Product Options

`unix-mcp-agent-harness` is structured into two decoupled layers so platform and AppSec teams can adopt protocol-level containment immediately or deploy the full autonomous triage worker:

* **Product 1 — Hardened MCP Server (`mcp_server.py`):** Drop-in JSON-RPC 2.0 `stdio` tool server for existing MCP hosts (**Claude Code, Cursor, Windsurf, Cline**, or internal agents). Enforces `safe_path()` jailing, Android/mobile secret blocking (`is_sensitive_path()`), isolated `--sandbox docker` `--network=none` builds, and hash-chained `audit.jsonl` logging.
* **Product 2 — Turnkey Dual-Agent Sandbox (`orchestrator.py` + `deploy/`):** Self-hosted autonomous bug-triage worker with `UID 10001`, `read_only: true`, `cap_drop: [ALL]`, `--worktree` patch isolation, separate inference bridge (`docker-compose.vpc.yml`) vs. `--network=none` builds, and `providers.py` routing.

### Deployment Options Comparison

| Dimension | Option A: Hardened MCP Server Only (`mcp_server.py`) | Option B: Full Autonomous Sandbox (`orchestrator.py` + `deploy/`) |
| :--- | :--- | :--- |
| **Target Buyer / Team** | Regulated Android/systems teams with existing MCP clients or internal agents | Platform, AppSec & Dev teams wanting a self-hosted autonomous triage & patch appliance |
| **Core Runtime** | Standalone JSON-RPC 2.0 `stdio` server + `audit_logger.py` | Coder + fresh-context Critic + `--worktree` + `providers.py` + `mcp_server.py` |
| **Security Boundary** | `safe_path()`, `is_sensitive_path()`, `compile_and_test` (`--sandbox docker` `--network=none`) | Option A + `UID 10001`, `read_only: true`, `cap_drop: [ALL]`, VPC inference separation |
| **Verification & Audit** | Deterministic `compile_and_test` + `git_diff` + SHA-256/HMAC `audit.jsonl` | Option A + independent Critic gate + token metering + verified `.patch` output |
| **LLM Routing** | Driven by your existing MCP host/IDE client | `providers.py` (`CLI > env > YAML`) across Ollama, vLLM, Bedrock, Vertex, Azure, OpenRouter |

---

## 3. Enterprise Security & Readiness Matrix

| Capability Pillar | Technical Control & Implementation | Verifiable Proof |
| :--- | :--- | :--- |
| **Hard Containment** | Canonical `safe_path()` (`realpath` + `commonpath`), `is_sensitive_path()` (`.env*`, `.git`, `.ssh`, `.aws`, `gradle.properties`, `local.properties`, `google-services.json`, `GoogleService-Info.plist`, keystores + `MCP_EXTRA_BLOCKED_PATHS`), rootless `UID 10001`, `--read-only`, `cap_drop: [ALL]`, `no-new-privileges:true`, `--network=none` per-build isolation | `test_redteam.py`, `test_phase3.py` (`test_05`) |
| **Model Sovereignty** | `providers.py` + `config.example.yaml` across Ollama, vLLM, Bedrock, Vertex AI, Azure, OpenRouter; `ProviderAPIError`, `audit_logger.py`, and `log_trajectory()` scrub `LLM_API_KEY` and secrets | `test_phase3.py` (`test_02`, `test_03`) |
| **Deterministic Verification** | Dual-agent Coder + fresh-context `run_critic` (`temperature=0.0`); `compile_and_test` across Gradle/JUnit XML, CMake/CTest, Cargo, Go, npm, pytest/unittest, Makefile, `kotlinc`, `g++`, `gcc`; `--worktree` non-mutating `.patch` output | `test_harness.py`, `eval.py` |
| **Compliance & Auditability** | Process-safe (`fcntl.flock`) SHA-256 / optional HMAC-SHA256 (`AUDIT_HMAC_KEY`) hash-chained `audit.jsonl` logging `session_start`, `tool_call`, `security_block`, `compile_and_test`, `git_diff_sha256`, token usage, and `session_end` | `audit_logger.py --verify`, `test_phase3.py` (`test_04`) |
| **Boundary Resilience** | Enforced blocking of traversal (`../`, `%2e`, `\x00`), symlinks, prefix collisions, `rg --` injection, poisoned build files, and malformed tool JSON across `mcp_server.py` + `orchestrator.py` | `eval.py --security-gate`, `demo_showcase.py --docker` |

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
> I built **`unix-mcp-agent-harness`**—an audit-grade, zero-framework MCP execution sandbox that deploys inside your AWS, GCP, or Azure VPC (or on-prem GPU node) wired strictly to the LLM your security team already approves:
> - **Hard Containment:** Path-jailed JSON-RPC tools (`safe_path()`), secret-file exclusion (including Android `gradle.properties` / `local.properties` / `google-services.json`), and ephemeral rootless `--network=none` build containers (`--sandbox docker`).
> - **Deterministic Critic Gate:** Patches run inside an isolated `--worktree` and only pass when `compile_and_test` exits `0` and an independent Critic verifies the `git diff`.
> - **Keyed Tamper-Evident Audit:** Every tool call, blocked request, token count, and diff hash is written to a SHA-256 / HMAC-SHA256 hash-chained `audit.jsonl` (`audit_logger.py --verify`).
>
> Here is a 2-minute run fixing an 8-thread C race condition, proving MCP tool-boundary blocks on 4 injected payloads, and catching 1-byte log tampering: **[Link to 2-Min Demo Video]**
>
> Repo & architecture brief: **[GitHub Repo Link]**
>
> Open to a 15-minute technical walkthrough this week to see if a 2-week fixed-fee VPC pilot makes sense for [Company]?
>
> Best,  
> Chris

### Template B — LinkedIn DM (CTO / VP Engineering / AppSec Lead)
> Hi [First Name] — saw your work leading engineering at [Company]. Quick share: we built an audit-grade, container-isolated MCP coding sandbox (`unix-mcp-agent-harness`) designed for regulated Android/mobile and systems teams that can't risk host shell exposure or cloud code egress.
>
> It separates VPC/Ollama model inference from ephemeral rootless `--network=none` build containers (`--sandbox docker`), isolates edits via `--worktree`, gates every fix with a deterministic compiler + Critic check, and outputs a SHA-256 / HMAC-SHA256 `audit.jsonl`.
>
> 2-min demo (race fix + MCP jail enforcement + tamper check): **[Link to 2-Min Demo Video]**  
> Code: **[GitHub Repo Link]**
>
> Happy to share our 1-page VPC pilot brief if your team is evaluating verifiable autonomous triage this quarter.
