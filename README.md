# unix-mcp-agent-harness

A zero-framework, systems-engineered autonomous coding harness built on a custom **Model Context Protocol (MCP) JSON-RPC 2.0 `stdio` server** and a dual-agent **Coder + Critic** verification loop—running 100% locally on Apple Silicon via Ollama.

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
  * Small-sample smoke baselines (too small for statistical significance claims; larger held-out benchmarks required before tuning conclusions):
  * **6-Task Default Suite (`eval_results.json`):** `custom-qwen` `2/6` (`avg_turns=6.0`, `50.6s/task`) vs. base `qwen2.5-coder:7b` `1/6` (`avg_turns=6.33`, `58.1s/task`).
  * **20-Task Held-Out Domain Suite (`eval_results_domain.json`):** `custom-qwen` `3/20` (`avg_turns=8.8`, `102.4s/task`, solving `ndk_cpp_031_14980c`) vs. base `qwen2.5-coder:7b` `2/20` (`avg_turns=8.65`, `88.9s/task`).

## Roadmap
* [x] Zero-dependency MCP `stdio` JSON-RPC 2.0 server with symlink-safe path-jail isolation (`mcp_server.py`)
* [x] Fresh-context Critic agent auditing `git diff` + deterministic diff/JUnit XML pre-checks (`orchestrator.py`)
* [x] Live token streaming, `--workspace` / `--task` flags, and `AGENTS.md` auto-loading
* [x] Fast offline unit & security test suite (`test_harness.py`, 20/20 passing)
* [x] **Phase 2 Adversarial Red-Team Security Suite (`test_redteam.py`, 8/8 passing) & `eval.py --security-gate`:** Verifies 100% refusal on prompt injections, symlink/dangling/chained-symlink escapes, traversal/null-byte/prefix-collision escapes, `.env`/secret + `MCP_EXTRA_BLOCKED_PATHS` isolation, `gradlew`/`CMakeLists.txt`/`Makefile`/`package.json` shell/socket injection, and structured JSON security violation logging (`--security-log`).
* [x] **Phase 3 Model-Agnostic Connector, Compliance Audit Trail & Enterprise VPC Bundle (`providers.py`, `audit_logger.py`, [`deploy/Dockerfile`](deploy/Dockerfile), [`deploy/docker-compose.yml`](deploy/docker-compose.yml), [`deploy/docker-compose.vpc.yml`](deploy/docker-compose.vpc.yml), [`.dockerignore`](.dockerignore), [`deploy/QUICKSTART.md`](deploy/QUICKSTART.md), `test_phase3.py`):** Supports Ollama, vLLM/TGI, Bedrock, Vertex AI, Azure OpenAI, and OpenRouter via `LLM_*` env vars / `config.example.yaml`, emits SHA-256 hash-chained `audit.jsonl` logs (`audit_logger.py --verify`), and ships hardened non-root Docker/Compose deployment manifests.
* [x] **Phase 4 Client Demo & Enterprise Sales Package ([`demo_showcase.py`](demo_showcase.py), [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md), [`SALES_KIT.md`](SALES_KIT.md), [`SALES_KIT.pdf`](SALES_KIT.pdf)):** One-command 3-act enterprise demo proving autonomous concurrency bug fix (`EXIT_CODE: 0` + Critic approval), `4/4` live prompt-injection/path-escape blocks, and SHA-256 `audit.jsonl` verification + 1-byte tamper detection, paired with a 2-page CTO/CISO technical brief, security matrix, 2-week VPC pilot plan, and outreach templates. See [`CHANGELOG.md`](CHANGELOG.md) for milestone history.
* [x] Layer 4 RLVR trajectory logging (`trajectories.jsonl`), deterministic task generator (`generate_tasks.py`), batch harvester (`harvest_rlvr.py`), audit packet (`audit_packet.py`), and 8-bit MLX LoRA → `Q4_K_M` GGUF export (`rlvr_mlx.py`, `Modelfile.custom`)
* [x] Held-out evaluation harness (`eval.py`) for comparing base vs. fine-tuned models
* [x] Containerized Linux execution backend (`--sandbox docker` with `--network=none` in `mcp_server.py` / `orchestrator.py`)
* [x] **Milestone 3:** Native on-device Android NDK (`llama.cpp` + JNI + Jetpack Compose) local agent port (`../android-ndk-agent`)
