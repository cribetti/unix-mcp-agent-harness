# AGENTS.md — `unix-mcp-agent-harness`

> **Project Status (2026-12-10):** Frozen as a personal research lab and portfolio piece (not a commercial product). See root [AGENTS.md](../AGENTS.md) and [README.md](README.md#known-limitations).

Project instructions and architectural reference for AI agents operating in this repository.

## 1. Architecture Overview

`unix-mcp-agent-harness` is a local, systems-engineered Coder + Critic agent harness built on two zero-framework Python components:

- **`orchestrator.py` (Dual-Agent Loop & OpenAI-Compatible Client):**
  - Connects to Ollama, vLLM, Bedrock, Vertex AI, Azure OpenAI, or OpenRouter (`providers.py`) with `reasoning_effort="none"`, `max_tokens=4096`, safe JSON tool-argument parsing, consecutive no-tool caps (max 2), loop/duplicate detection (including unchanged `compile_and_test`), Critic build reuse, and token metering (`session_end.token_usage`).
  - Disables raw text `extract_fallback_tool_calls()` parsing by default (opt-in via `--allow-fallback-tool-calls`).
  - **Workspace Modes:**
    - Isolated scratch mode (default when `--workspace` is omitted): initializes an ephemeral temp git repo (explicit `./workspace` reset requires `--init-scratch`).
    - External repository mode (`--workspace <path>`): preserves the target repository without wiping, injects initial `find_files('*')`, and supports `--worktree` (`MCP_ISOLATED_WORKTREE=1`) to isolate edits in a temporary `git worktree` and emit a `.patch` artifact without mutating the source branch.
    - Automatically loads `AGENTS.md` from the target workspace root into both the Coder and Critic system prompts.
  - **Locked Trajectory Logging:** `log_trajectory()` uses `fcntl.flock` and `audit_logger.redact_sensitive()` to prevent corruption and secret leakage.
  - **Deterministic Critic Gate (`run_critic`):**
    - Triggered whenever `compile_and_test` returns `EXIT_CODE: 0` (reusing verified build output when workspace state is unchanged).
    - Runs in a fresh context (`temperature=0.0`) auditing `SPEC`, `TEST OUTPUT`, and `GIT DIFF`.
    - Capped at `2` Critic rejections before halting cleanly.

- **`mcp_server.py` (v0.2.0 — JSON-RPC 2.0 `stdio` MCP Server):**
  - Exposes `unix-sandbox-mcp` (`protocolVersion: 2024-11-05`) over `stdin`/`stdout`.
  - Spawned as a subprocess by `MCPClient` in `orchestrator.py`.
  - Supports `--sandbox host` (default) or `--sandbox docker` (`docker run --rm --network=none --user 10001:10001 --read-only --cap-drop=ALL --security-opt=no-new-privileges:true ...`, plus `--require-sandbox` fail-closed mode) for `compile_and_test`.

- **`rlvr_mlx.py` (Rejection-Sampling SFT Exporter & Apple MLX LoRA Runner):**
  - Reads Critic-approved, `EXIT_CODE: 0` runs logged to `trajectories.jsonl` by `orchestrator.py` (`--trajectories`), filtering legacy `"git_diff": "No changes."` rows by default.
  - Preserves structured `tool_calls` and OpenAI `tools` schemas for `chat_template.jinja` parity (`mlx_data/train.jsonl`, `mlx_data/valid.jsonl`), auto-unloads Ollama models (`ollama stop`), trains 8-bit base (`mlx-community/Qwen2.5-Coder-7B-Instruct-8bit`) with `AdamW` (`eps=1e-5`, `max_seq_length=8192`, `--grad-checkpoint`), checks finite weights (`verify_adapter_finite()`), fuses adapters (`--fuse`), exports `.gguf` (`--export-gguf` + `--quantize Q4_K_M` via `llama-quantize`), and writes `Modelfile.custom`.

- **`generate_tasks.py`, `harvest_rlvr.py`, `audit_packet.py` & `eval.py` (Task Generation, Batch Harvest, Audit & Eval):**
  - `generate_tasks.py` creates deterministic Android/Kotlin/NDK/C and OWASP MASVS task suites (`generated_tasks.json`, `generated_eval_tasks.json`).
  - `harvest_rlvr.py` batch-runs `orchestrator.py` across generated tasks (materializing temp git workspaces when `workspace_files` is present).
  - `audit_packet.py` generates `AUDIT_PACKET.md` from `trajectories.jsonl` + `eval_results*.json` for External Auditor gate review before RLVR training.
  - `eval.py` benchmarks Ollama/enterprise models (`--models`) across the 6-task default suite or `--tasks-file` without polluting `trajectories.jsonl` (running `test_redteam.py --security-gate` first), outputting pass rate, average turns, and `eval_results.json`.

- **Enterprise Packaging, Security, Audit, Demo & Hygiene (`providers.py`, `audit_logger.py`, `deploy/`, `demo_showcase.py`, `maintenance_check.py`, `recovery_snapshot.py`):**
  - `providers.py` + `config.example.yaml` (`requirements.txt` deps): Unified provider resolution (`CLI > env > YAML > preset`) across Ollama, vLLM/TGI, Bedrock, Vertex AI, Azure OpenAI, and OpenRouter with API-key redaction (`ProviderAPIError`, `sanitize_error_message()`).
  - `audit_logger.py`: Process-safe (`fcntl.flock`), SHA-256 hash-chained `audit.jsonl` compliance logger (`--audit-log` / `MCP_AUDIT_LOG`), offline verifier (`--verify`), and sanitized diagnostic bundle exporter (`--export-diag`).
  - `deploy/`: Hardened non-root container deployment bundle (`deploy/Dockerfile`, `deploy/docker-compose.yml`, `deploy/docker-compose.vpc.yml`, `deploy/QUICKSTART.md`, `.dockerignore`) enforcing `UID 10001`, `read_only: true`, `network_mode: none` default, `cap_drop: [ALL]`, and `no-new-privileges:true`.
  - `demo_showcase.py` + `DEMO_SCRIPT.md` + `SALES_KIT.md` / `SALES_KIT.pdf`: One-command 3-act enterprise demo (`--docker` runs inside the hardened container) and client technical brief.
  - `maintenance_check.py` & `recovery_snapshot.py`: Automated hygiene runner (unit/red-team/Phase 3 tests, `demo_showcase.py`, orphan-file audit, markdown link check, live Docker container smoke check, `SALES_KIT.pdf` freshness, and `SESSION_HANDOFF.md` snapshot refresh) and `CHANGELOG.md` milestone log.

## 2. Path-Jail Security Rules

All filesystem tools in `mcp_server.py` are strictly confined to `WORKSPACE`:

- **Workspace Resolution (`resolve_workspace`):** Reads `--workspace <path>` (or `MCP_WORKSPACE` env var, defaulting to `./workspace`) and canonicalizes it via `os.path.realpath(os.path.abspath(...))`.
- **Symlink-Safe Path Jail (`safe_path`):**
  - Resolves the full candidate path via `os.path.realpath(candidate)` (covering both parent directories, chained/dangling symlinks, and leaf symlinks, while supporting non-existent target files for `write_file`).
  - Blocks null bytes (`\x00` / `%00`), URL/double-URL-encoded traversal, home-relative (`~`) paths, prefix-collision sibling paths, and sensitive files/directories (`is_sensitive_path()`: `.env*`, `.git`, `.ssh`, `.aws`, `.gnupg`, credentials, keystores, `gradle.properties`, `local.properties`, `google-services.json`, `GoogleService-Info.plist`, `.pem`/`.key`/`.p12`/`.jks`, plus client-configurable globs via `MCP_EXTRA_BLOCKED_PATHS` / `--extra-blocked-paths` / `security.extra_blocked_paths` in `providers.load_runtime_config()`).
  - Enforces `os.path.commonpath([WORKSPACE, target]) == WORKSPACE` across `read_file`, `write_file`, `edit_file`, `find_files`, and `grep_search`.
  - Any breach emits a structured JSON `security_violation` event (`stderr` + optional `--security-log` / `MCP_SECURITY_LOG`) and raises `SecurityViolationError` (`ValueError`).
- **Build/Socket Guard (`validate_compile_workspace`):** `compile_and_test` rejects arguments, shell-metacharacter/flag filenames, poisoned `gradlew`/`CMakeLists.txt`/`Makefile`/`package.json`/`pyproject.toml`/`Cargo.toml`/`go.mod`, poisoned polyglot process calls, and raw socket/network egress calls (`SOCKET_EGRESS_PATTERNS`).
- **Directory Pruning (`PRUNE_DIRS`):** `find_files` and `grep_search` skip `.git`, `.gradle`, `build`, `.idea`, `.cxx`, `captures`, `__pycache__`, `.pytest_cache`, `.venv`, and `node_modules` (plus `SENSITIVE_DIRS` and secret globs).
- **Kotlin Sanitization (`sanitize_kotlin`):** `write_file` and `edit_file` strip `import kotlin.test.*` lines from `.kt` files so standalone `kotlinc` + `assert(condition)` runs without missing-test-dependency errors.

## 3. MCP Tool Schemas (`mcp_server.py`)

| Tool | Arguments | Description |
| :--- | :--- | :--- |
| `find_files` | `pattern?: string` (default `"*"`), `max_results?: integer` (default `100`) | Lists workspace-relative files matching space/comma-separated globs (falling back to workspace listing on 0 matches), excluding `PRUNE_DIRS`. |
| `grep_search` | `query: string` (required), `path?: string` (default `"."`), `max_results?: integer` (default `60`) | Regex/substring search via `rg` (with Python fallback) returning `path:line:content` (lines truncated at 240 chars). |
| `read_file` | `path: string` (required), `start_line?: integer`, `end_line?: integer` | Line-numbered file reader with optional 1-based inclusive line window and 7,000-char truncation. |
| `edit_file` | `path: string` (required), `old_str: string` (required), `new_str: string` (required) | Surgical exact-match replacement (with unique-indentation fallback); requires unique match and previews edited context. |
| `write_file` | `path: string` (required), `content: string` (required) | Creates or overwrites a file inside `WORKSPACE` (auto-creating parent directories). |
| `compile_and_test` | *(none)* | Auto-detects project type in priority order: (1) `./gradlew testDebugUnitTest --stacktrace` (180s), (2) `CMakeLists.txt` + `cmake`/`ctest` (60s), (3) `Cargo.toml` (`cargo test`, 120s), (4) `go.mod` (`go test ./...`, 90s), (5) `package.json` (`npm test`, 90s), (6) `pyproject.toml`/`pytest.ini`/`test_*.py` (`pytest` or `unittest`, 60s), (7) `Makefile` (`make test`, 60s), (8) `kotlinc` + `java -ea MainKt` (45s), (9) `g++ -std=c++17 *.cpp` (30s), (10) `gcc *.c` (30s). Output truncated head+tail at 7,500 chars. |
| `git_diff` | *(none)* | Runs `git add -N` on polyglot source/build globs (`.kt`, `.kts`, `.java`, `.c`, `.cpp`, `.cc`, `.h`, `.hpp`, `.py`, `.ts`, `.tsx`, `.js`, `.jsx`, `.go`, `.rs`, `.xml`, `.gradle`, `.properties`, `.yaml`, `.yml`, `.json`, `.toml`, `.md`, `CMakeLists.txt`, `Makefile`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`) and returns `git diff HEAD` excluding `build/`, `.gradle/`, `node_modules/`, `__pycache__/`, and `.pytest_cache/` (10,000-char cap). |

## 4. Verification Commands

Run from the `unix-mcp-agent-harness/` directory (using the parent `../.venv` Python environment):

```bash
# 1. Fast unit, Phase 3/4 & adversarial red-team security suites (35/35 passing)
../.venv/bin/python -m unittest test_phase3.py test_redteam.py test_harness.py -v

# 2. Full automated hygiene check (tests + demo + orphan/link audit + Docker smoke + PDF + snapshot)
../.venv/bin/python maintenance_check.py

# 3. CLI flags check & hardened Docker demo
../.venv/bin/python orchestrator.py --help
../.venv/bin/python demo_showcase.py --docker

# 4. MCP server JSON-RPC 2.0 stdio smoke test (initialize + tools/list + path-jail check)
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"../../etc/passwd"}}}\n' | ../.venv/bin/python mcp_server.py --workspace ./workspace

# 5. Run against an external repository (non-destructive) with a task string or file
../.venv/bin/python orchestrator.py --workspace /path/to/repo --task /path/to/task.md --model qwen2.5-coder:7b
```
