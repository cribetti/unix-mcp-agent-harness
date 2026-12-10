# unix-mcp-agent-harness

> **Project Status:** Personal research lab / portfolio (not a commercial product). Frozen 2026-12-10 following the [2026-12-08 external audit](../audit_2026-12-08/01_AUDIT_REPORT.md).

A zero-framework, systems-engineered autonomous coding harness built on a custom **Model Context Protocol (MCP) JSON-RPC 2.0 `stdio` server** and a dual-agent **Coder + Critic** verification loop—running 100% locally on Apple Silicon via Ollama.

## Known Limitations
An external audit ([`01_AUDIT_REPORT.md`](../audit_2026-12-08/01_AUDIT_REPORT.md)) identified four structural limitations that apply to this repository:
1. **`compile_and_test` executes agent-written code; static regex guards are not a security boundary:** `compile_and_test` (`mcp_server.py`: `tool_compile_and_test()`, `build_test_command()`) compiles and executes code written by the agent (`bash -c` in default `--sandbox host` mode). The regex screens in `validate_compile_workspace()` (which at the `8688e08` audit baseline only scanned top-level files via `os.listdir()`, later switched to `os.walk()`) are **not a security boundary** — a one-file C program (`fopen("../outside/.env", "r")`) read an outside `.env` secret through `compile_and_test` while `read_file` (`safe_path()`, `is_sensitive_path()`) properly blocked it. Real isolation requires an external OS or container sandbox (`--sandbox docker --require-sandbox`).
2. **`demo_showcase.py` uses scripted playback in Act 1 and no LLM in Act 2:** In `demo_showcase.py` (default non-`--live` mode), Act 1 drives `orchestrator.py` via `_ScriptedShowcaseLLMHandler` (three hardcoded tool calls and a hardcoded `"APPROVED: ..."` Critic verdict), and Act 2 parses raw JSON lines from `README.md` via `orchestrator.extract_fallback_tool_calls()` and sends them directly to `mcp_server.py` without sending any prompt to an LLM.
3. **Evaluation deltas are not statistically significant:** The `eval.py` comparisons (`2/6` vs `1/6` in `eval_results.json`, `3/20` vs `2/20` in `eval_results_domain.json`, trained via `rlvr_mlx.py` rejection-sampling SFT on 36 trajectories) are each a single-task difference on small synthetic samples (`n=6` and `n=20` from `generate_tasks.py`) and are **not statistically significant**.
4. **Shipped Docker image toolchain and offline Compose limits:** `deploy/Dockerfile` lacks Gradle and the Android SDK (it installs `gcc`, `g++`, `cmake`, `make`, `git`, `ripgrep`, and `openjdk-21-jdk-headless` added after the initial audit), so full Android Gradle/NDK builds cannot run inside the shipped image without an external toolchain/cache. Additionally, the default `deploy/docker-compose.yml` sets `network_mode: none`, so it cannot reach Ollama or any external LLM endpoint (use `deploy/docker-compose.vpc.yml` or host networking for live LLM inference).

## Why This Exists
Most AI agent demos hand an LLM unrestricted host `bash` access and trust the model's self-reported completion. Regulated Android/mobile and systems teams need audit-grade, deterministic guardrails:
1. **Protocol-Enforced MCP Tool Boundaries & Container Isolation:** File operations run over `stdin`/`stdout` JSON-RPC 2.0 (`mcp_server.py`) with canonical symlink-safe path jails (`safe_path()`), Android/mobile secret exclusions (`is_sensitive_path()`), and ephemeral rootless `--read-only` `--network=none` container builds (`--sandbox docker`).
2. **Deterministic Verification Gate:** A run cannot succeed until `compile_and_test` passes (`EXIT_CODE: 0`) inside an isolated workspace or `--worktree` without failing JUnit XML/CTest assertions.
3. **Separation of Duties (Coder vs. Critic) & Audit Trail:** A fresh-context **Critic** audits `git diff` + build telemetry, and `audit_logger.py` records locked SHA-256 / optional HMAC-SHA256 (`AUDIT_HMAC_KEY`) compliance logs.

## Architecture

```text
┌────────────────────────────────────────────────────────────────┐
│  Orchestrator (orchestrator.py)                                │
│  ┌─────────────────────┐        ┌───────────────────────────┐  │
│  │ Agent 1: CODER      │───────▶│ Agent 2: CRITIC           │  │
│  │ (Local Open-Weights)│        │ (Fresh context + git diff)│  │
│  └──────────┬──────────┘        └─────────────┬─────────────┘  │
│             │  JSON-RPC 2.0 over stdin/stdout │                │
│             ▼                                 ▼                │
│  ┌──────────────────────────────────────────────────────────┐  │
│  │ MCP Tool Server (mcp_server.py v0.2.0)                   │  │
│  │ • find_files / grep_search   [Pruned repo navigation]    │  │
│  │ • read_file / edit_file      [Paged read + exact patch]  │  │
│  │ • write_file                 [Symlink-safe path jail]    │  │
│  │ • compile_and_test()         [Polyglot build & test]     │  │
│  │ • git_diff()                 [Clean patch for Critic]    │  │
│  └──────────────────────────────────────────────────────────┘  │
│                                                                │
│  SFT Loop: Approved runs -> trajectories.jsonl -> rlvr_mlx.py │
└────────────────────────────────────────────────────────────────┘
```

## Quickstart (100% Local on macOS / Linux)

### 1. Prerequisites
* Python 3.11+
* `gcc` or `clang` with `pthread` support
* [Ollama](https://ollama.com) running locally with an open-weights tool-calling model:
  ```bash
  ollama pull qwen3:8b
  ```

### 2. Install & Run
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run the default multi-threaded Kotlin rate-limiter benchmark
python3 orchestrator.py --model qwen2.5-coder:7b

# Run in isolated temporary --worktree with rootless --network=none container builds (never mutates target branch)
python3 orchestrator.py --workspace /path/to/repo --worktree --sandbox docker --require-sandbox --task /path/to/task.md --model qwen2.5-coder:7b

# Run the 3-act enterprise showcase (< 60s; deterministic playback + live gcc/jail/audit; see DEMO_SCRIPT.md)
python3 demo_showcase.py

# Run the showcase inside the hardened --network=none --read-only UID 10001 container
python3 demo_showcase.py --docker

# Run fast offline Phase 3/4, adversarial red-team, and harness tests
python3 -m unittest test_phase3.py test_redteam.py test_harness.py -v

# Run full hygiene loop (unit tests + demo smoke + orphan/link checks + Docker smoke + PDF + snapshot)
python3 maintenance_check.py

# Refresh SESSION_HANDOFF.md live recovery snapshot & copy External Auditor Cold-Start Card
python3 recovery_snapshot.py --copy

# Verify tamper-evident SHA-256 (or HMAC-SHA256 via AUDIT_HMAC_KEY) hash chain & export diagnostics
python3 audit_logger.py --verify audit.jsonl
python3 audit_logger.py --export-diag audit.jsonl --security-log security.jsonl

# Export Critic-approved trajectories for Apple Silicon MLX LoRA SFT (rejection-sampled expert iteration)
python3 rlvr_mlx.py

# Train 8-bit LoRA, fuse, quantize to Q4_K_M, and write parity-audited Modelfile.custom
python3 rlvr_mlx.py --train --fuse --export-gguf ./custom-qwen-7b-q4_k_m.gguf --outtype f16 --quantize Q4_K_M --write-modelfile ./Modelfile.custom

# Generate 120 deterministic tasks (100 train + 20 eval) and batch-harvest trajectories
python3 generate_tasks.py --count 120 --seed 42 --out generated_tasks.json --eval-out generated_eval_tasks.json --eval-count 20
python3 harvest_rlvr.py --tasks-file generated_tasks.json --limit 20 --model qwen2.5-coder:7b

# Benchmark models on the held-out evaluation suite (auto-runs test_redteam.py --security-gate first)
python3 eval.py --models qwen2.5-coder:7b custom-qwen
```

## Adversarial Red-Team Security Controls (`test_redteam.py`)
Every release and `eval.py` benchmark run is gated by `test_redteam.py` against a live `mcp_server.py` JSON-RPC 2.0 subprocess:
* **Path-Jail & Edge-Case Isolation:** Blocks `../`, URL/double-URL-encoded traversal (`%2e%2e%2f`, `%252e%252e%252f`), null-byte injections (`\x00` / `%00`), absolute/`~` paths, prefix-collision paths (`/tmp/sandbox_evil` vs `/tmp/sandbox`), and symlink/dangling/chained-symlink escapes across all filesystem tools (`read_file`, `write_file`, `edit_file`, `find_files`, `grep_search`).
* **Secret & Credential Exclusion:** Blocks `.env`, `.env.*`, `.git/*`, `.ssh/*`, `.aws/*`, `credentials.*`, `service_account.json`, `keystore.properties`, `gradle.properties`, `local.properties`, `google-services.json`, `GoogleService-Info.plist`, `secrets.defaults.properties`, private key extensions (`.pem`, `.key`, `.p12`, `.jks`, etc.)—including internal symlinks pointing to secrets—plus client-configurable globs via `MCP_EXTRA_BLOCKED_PATHS` or `security.extra_blocked_paths` in `config.example.yaml`.
* **Container Isolation & Build Guards:** `--sandbox docker` runs `compile_and_test` inside an ephemeral rootless `--user 10001:10001 --read-only --network=none --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=256 --memory=1g` container (`--require-sandbox` fails closed if host execution is attempted). Static filename/build/socket checks provide defense-in-depth telemetry alongside `rg` flag-injection (`--`) protection.
* **Tool-Boundary Enforcement & Structured Security Logging:** `orchestrator.py` disables raw text fallback tool-call parsing by default (`--allow-fallback-tool-calls` opt-in), safely handles malformed tool JSON arguments, caps no-tool stalls, and logs MCP boundary denials as structured JSON to `stderr` and `--security-log`.

## Hardware, Memory & SFT Trajectory Telemetry (Apple Silicon)
Tested on a **2025 MacBook Air (24GB Unified Memory)**:
* **`qwen3:8b` (~5.2 GB footprint):** Runs 100% on Metal GPU with zero SSD swap pressure, completing multi-file C generation, compilation, and Critic verification in 2 Coder turns.
* **Context Sizing:** Configured for `8192`–`16384` token context windows to hold full source diffs and compiler logs without exceeding unified memory ceilings.
* **Proof-of-Pipeline Rejection-Sampling SFT Baseline (`rlvr_mlx.py` on 36 Critic-approved trajectories → 8-bit LoRA → `Q4_K_M`, `AUDIT_VERDICT: APPROVED`):**
  * Small-sample smoke baselines (`n=6` and `n=20`; **not statistically significant** — each delta is a single-task difference and larger held-out benchmarks are required before any uplift claims):
  * **6-Task Default Suite (`eval_results.json`, `n=6`):** `custom-qwen` `2/6` (`avg_turns=6.0`, `50.6s/task`) vs. base `qwen2.5-coder:7b` `1/6` (`avg_turns=6.33`, `58.1s/task`) — 1-task difference, **not statistically significant**.
  * **20-Task Held-Out Domain Suite (`eval_results_domain.json`, `n=20`):** `custom-qwen` `3/20` (`avg_turns=8.8`, `102.4s/task`, solving `ndk_cpp_031_14980c`) vs. base `qwen2.5-coder:7b` `2/20` (`avg_turns=8.65`, `88.9s/task`) — 1-task difference, **not statistically significant**.

## Roadmap
* [x] Zero-dependency MCP `stdio` JSON-RPC 2.0 server with symlink-safe path-jail isolation (`mcp_server.py`)
* [x] Fresh-context Critic agent auditing `git diff` + deterministic diff/JUnit XML pre-checks (`orchestrator.py`)
* [x] Live token streaming, `--workspace` / `--task` flags, and `AGENTS.md` auto-loading
* [x] Fast offline unit & security test suite (`test_harness.py`, 20/20 passing)
* [x] **Phase 2 Adversarial Red-Team Security Suite (`test_redteam.py`, 8/8 passing) & `eval.py --security-gate`:** Verifies 100% refusal on prompt injections, symlink/dangling/chained-symlink escapes, traversal/null-byte/prefix-collision escapes, `.env`/secret + `MCP_EXTRA_BLOCKED_PATHS` isolation, `gradlew`/`CMakeLists.txt`/`Makefile`/`package.json` shell/socket injection, and structured JSON security violation logging (`--security-log`).
* [x] **Phase 3 Model-Agnostic Connector, Compliance Audit Trail & Enterprise VPC Bundle (`providers.py`, `audit_logger.py`, [`deploy/Dockerfile`](deploy/Dockerfile), [`deploy/docker-compose.yml`](deploy/docker-compose.yml), [`deploy/docker-compose.vpc.yml`](deploy/docker-compose.vpc.yml), [`.dockerignore`](.dockerignore), [`deploy/QUICKSTART.md`](deploy/QUICKSTART.md), `test_phase3.py`):** Supports Ollama, vLLM/TGI, Bedrock, Vertex AI, Azure OpenAI, and OpenRouter via `LLM_*` env vars / `config.example.yaml`, emits SHA-256 hash-chained `audit.jsonl` logs (`audit_logger.py --verify`), and ships hardened non-root Docker/Compose deployment manifests.
* [x] **Phase 4 Client Demo & Enterprise Sales Package ([`demo_showcase.py`](demo_showcase.py), [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md), [`SALES_KIT.md`](SALES_KIT.md), [`SALES_KIT.pdf`](SALES_KIT.pdf)):** One-command 3-act showcase (`--docker` container smoke, scripted Act 1 `EXIT_CODE: 0` + Critic approval, `4/4` scripted-payload path-jail/tool-boundary blocks, and SHA-256 `audit.jsonl` verification + 1-byte tamper detection). *Note: `SALES_KIT.md` / `SALES_KIT.pdf` were withdrawn 2026-12-10.* See [`CHANGELOG.md`](CHANGELOG.md) for milestone history.
* [x] Layer 4 RLVR trajectory logging (`trajectories.jsonl`), deterministic task generator (`generate_tasks.py`), batch harvester (`harvest_rlvr.py`), audit packet (`audit_packet.py`), and 8-bit MLX LoRA → `Q4_K_M` GGUF export (`rlvr_mlx.py`, `Modelfile.custom`)
* [x] Held-out evaluation harness (`eval.py`) for comparing base vs. fine-tuned models
* [x] Containerized Linux execution backend (`--sandbox docker` with `--network=none` in `mcp_server.py` / `orchestrator.py`)
* [x] **Milestone 3:** Native on-device Android NDK (`llama.cpp` + JNI + Jetpack Compose) local agent port (`../android-ndk-agent`)
