# Quickstart Guide (`deploy/`)

Deploy the hardened `unix-mcp-agent-harness` sandbox inside your corporate VPC or air-gapped build node, verify sandbox isolation offline (`network_mode: none`), route inference to your approved LLM endpoint, and verify the tamper-evident SHA-256 (or HMAC-SHA256) compliance audit log.

---

## 1. Prerequisites (30 seconds)
- Docker Engine `24+` with `docker compose` v2
- A target repository on the host (e.g. `export TARGET_WORKSPACE=/abs/path/to/repo`, or use `../workspace`)

Create the local workspace and compliance log directory from `unix-mcp-agent-harness/deploy`:

```bash
cd unix-mcp-agent-harness/deploy
mkdir -p ../workspace logs && chmod 777 logs
```

*(In production, `chown 10001:10001 logs && chmod 750 logs` locks the audit directory strictly to container UID `10001`.)*

---

## 2. Build & Self-Verify the Air-Gapped Container (`network_mode: none`) (60 seconds)

The default [`docker-compose.yml`](docker-compose.yml) (built from [`Dockerfile`](Dockerfile), with [`docker-compose.vpc.yml`](docker-compose.vpc.yml) for sidecar/VPC routing; see also [`README.md`](../README.md)) enforces `user: "10001:10001"`, `read_only: true`, `network_mode: none`, `cap_drop: [ALL]`, `no-new-privileges:true`, and a read-only `/workspace` mount:

```bash
# Build image (uses ../.dockerignore to exclude local .gguf/weights)
docker compose build agent-sandbox
# Or via Docker CLI directly:
docker build -t unix-mcp-agent-harness:enterprise -f Dockerfile ..

# Run the built-in red-team suite inside the air-gapped container (Compose or Docker CLI)
docker compose run --rm -e MCP_AUDIT_LOG= -e MCP_SECURITY_LOG= --entrypoint python agent-sandbox -m unittest test_redteam.py -v
docker run --rm --user 10001:10001 --read-only --network=none --cap-drop=ALL --security-opt=no-new-privileges:true \
  --tmpfs /tmp:rw,exec,nosuid,nodev,uid=10001,gid=10001,size=256m \
  --tmpfs /home/agent:rw,noexec,nosuid,nodev,uid=10001,gid=10001,size=64m \
  --entrypoint python unix-mcp-agent-harness:enterprise -m unittest test_redteam.py -v

# One-command 3-act enterprise showcase inside the locked-down container:
../../.venv/bin/python ../demo_showcase.py --docker
```

Expected output: every path-traversal, symlink-escape, `.env`/secret-isolation, command-injection, provider-routing, and audit-chain integrity test passes with `OK` under `network_mode: none`.

### 1-Command Claude Code / MCP Client Integration (Product 1)
To use `mcp_server.py` directly inside **Claude Code**, **Cursor**, or **Claude Desktop** with strict path jails, Android secret exclusions, HMAC audit logging, and fail-closed `--network=none` builds, add `.mcp.json` (or `claude_desktop_config.json`) in your target repo:

```bash
claude mcp add --scope project unix-sandbox-mcp -- \
  /abs/path/to/.venv/bin/python /abs/path/to/unix-mcp-agent-harness/mcp_server.py \
  --workspace . --sandbox docker --require-sandbox \
  --audit-log ./logs/audit.jsonl --security-log ./logs/security.jsonl
```

Or copy directly into `.mcp.json` / `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "unix-sandbox-mcp": {
      "command": "/abs/path/to/.venv/bin/python",
      "args": [
        "/abs/path/to/unix-mcp-agent-harness/mcp_server.py",
        "--workspace", ".",
        "--sandbox", "docker",
        "--require-sandbox",
        "--audit-log", "./logs/audit.jsonl",
        "--security-log", "./logs/security.jsonl"
      ],
      "env": {
        "AUDIT_HMAC_KEY": "replace-with-32-byte-secret"
      }
    }
  }
}
```

---

## 3. Configure Your LLM Provider (Zero Code Changes)

### Option A — Enterprise Cloud / VPC Endpoint (Bedrock, Vertex, Azure, vLLM, OpenRouter)
Export the four model-agnostic environment variables (or copy `../config.example.yaml` to `../config.yaml` and set `LLM_CONFIG=/app/config.yaml`):

```bash
# Example 1: Self-hosted vLLM inside corporate VPC
export LLM_PROVIDER=vllm
export LLM_BASE_URL=http://vllm.internal.vpc:8000/v1
export LLM_API_KEY=EMPTY
export LLM_MODEL=Qwen/Qwen2.5-Coder-32B-Instruct

# Example 2: AWS Bedrock (via Bedrock Access Gateway / LiteLLM VPC proxy)
export LLM_PROVIDER=bedrock
export LLM_BASE_URL=https://bedrock-gateway.internal.vpc/v1
export LLM_API_KEY="$BEDROCK_GATEWAY_TOKEN"
export LLM_MODEL=anthropic.claude-3-5-sonnet-20241022-v2:0

# Example 3: GCP Vertex AI OpenAI-compatible endpoint
export LLM_PROVIDER=vertex
export LLM_BASE_URL="https://us-central1-aiplatform.googleapis.com/v1beta1/projects/${GCP_PROJECT_ID}/locations/us-central1/endpoints/openapi"
export LLM_API_KEY="$(gcloud auth print-access-token)"
export LLM_MODEL=google/gemini-2.5-pro

# Example 4: Azure OpenAI Service
export LLM_PROVIDER=azure
export LLM_BASE_URL="https://${AZURE_OPENAI_RESOURCE}.openai.azure.com/openai/v1"
export LLM_API_KEY="$AZURE_OPENAI_API_KEY"
export LLM_MODEL=gpt-4o
```

### Option B — 100% Air-Gapped Local Ollama Sidecar
Use `docker-compose.vpc.yml` (which places `agent-sandbox` and `ollama` on an `internal: true` bridge with zero internet egress):

```bash
docker compose -f docker-compose.vpc.yml --profile local-ollama up -d ollama
docker compose -f docker-compose.vpc.yml exec ollama ollama pull qwen2.5-coder:7b
export LLM_PROVIDER=ollama
export LLM_BASE_URL=http://ollama:11434/v1
export LLM_MODEL=qwen2.5-coder:7b
```

---

## 4. Run a Hardened Autonomous Triage Session (90 seconds)

### Read-Only Audit / Smoke Check (Default)
The default `docker-compose.yml` mounts `${TARGET_WORKSPACE}` as **read-only (`read_only: true`)** with `network_mode: none`:

```bash
TARGET_WORKSPACE=/abs/path/to/repo \
  docker compose run --rm agent-sandbox --workspace /workspace --help
```

### Active Patch & Verify Mode (`:rw` Workspace or `--worktree` + Separate Inference vs. Build Isolation)
By architecture, inference connectivity (`orchestrator.py` → local Ollama sidecar or VPC LLM gateway) is separated from untrusted build/test execution (`compile_and_test`):
- **Use `docker-compose.yml`** (`network_mode: none`, `:ro` workspace) strictly for **offline self-verification (`test_redteam.py`, `demo_showcase.py`, `audit_logger.py --verify`)**. It has no network interface and intentionally cannot reach external/sidecar LLMs.
- **Use `docker-compose.vpc.yml`** (on the `agent_internal` `internal: true` bridge) for **live Coder + Critic runs** against the air-gapped Ollama sidecar or VPC gateway, while mounting `:rw` (or running `--worktree` directly on the host/VM with `--sandbox docker --require-sandbox` so every `compile_and_test` runs inside an ephemeral rootless `--network=none` container).

> **Note on Docker-outside-of-Docker (`--sandbox docker` from inside Compose):** To launch sibling `--network=none` `compile_and_test` containers from inside a containerized orchestrator, deploy a least-privilege rootless Docker socket proxy (e.g., `tecnativa/docker-socket-proxy` permitting `CONTAINERS=1` only) or run `orchestrator.py --sandbox docker --worktree` directly on the Linux build VM while keeping inference endpoints locked to VPC ingress/egress ACLs.

```bash
# With air-gapped local Ollama sidecar (logs & trajectories written to ./logs):
docker compose -f docker-compose.vpc.yml run --rm \
  -v /abs/path/to/repo:/workspace:rw \
  agent-sandbox \
  --workspace /workspace \
  --worktree \
  --task "Fix the thread-safety bug in TokenBucket.kt and verify all unit tests pass."

# Or run directly on host/VM with strict ephemeral container isolation for builds/tests:
../../.venv/bin/python ../orchestrator.py \
  --workspace /abs/path/to/repo \
  --worktree \
  --sandbox docker \
  --require-sandbox \
  --task "Fix the thread-safety bug in TokenBucket.kt and verify all unit tests pass."
```

---

## 5. Verify Tamper-Evident Compliance Audit Trail (30 seconds)

Every session writes an append-only, SHA-256 hash-chained `audit.jsonl` file (`prev_hash` → `entry_hash`) capturing `session_start`, `tool_call`, `security_block`, `compile_and_test` verdicts, `git_diff` SHA-256 digest, and `session_end`:

```bash
# Verify cryptographic hash-chain integrity inside the container (exit 0 = untampered, exit 1 = tampered)
docker compose run --rm --entrypoint python agent-sandbox /app/audit_logger.py --verify /var/log/agent-sandbox/audit.jsonl

# Or verify directly on the host using the project virtualenv
../../.venv/bin/python ../audit_logger.py --verify ./logs/audit.jsonl
```

### Built-In Container Hardening Summary
| Control | Setting |
| :--- | :--- |
| Non-root execution | `user: "10001:10001"` (no login shell) |
| Immutable container rootfs | `read_only: true` + `tmpfs` for `/tmp` (`exec,nosuid,nodev`) & `/home/agent` (`nosuid,nodev`, writable `.gradle`) |
| Network isolation | `network_mode: none` for `docker-compose.yml` & `--sandbox docker` builds; `internal: true` bridge in `docker-compose.vpc.yml` |
| Privilege escalation | `security_opt: ["no-new-privileges:true"]` |
| Linux capabilities | `cap_drop: [ALL]` |
| Resource limits | `cpus: "2.0"`, `mem_limit: 2g`, `pids_limit: 256` |
| Secret & trajectory hygiene | `LLM_API_KEY` scrubbed from errors, `audit.jsonl`, & `trajectories.jsonl`; optional `AUDIT_HMAC_KEY` signing |

---

## 6. Support & Diagnostics Workflow (Business-Hours Async)

Pilot and enterprise deployments operate **100% inside your VPC** with zero inbound access, zero SSH/VPN tunnels, and zero 24/7 on-call pager requirements. Support is provided **asynchronously during standard US Eastern business hours (`Mon–Fri, 9:00 AM – 6:00 PM ET`)** with rapid turnaround from offline-exported, secret-redacted diagnostic artifacts:

1. **Generate a One-Command Sanitized Diagnostic Bundle (`--export-diag`):**
   ```bash
   # Inside the container (prints JSON to stdout for copy-paste, or pass --out /var/log/agent-sandbox/diag.json)
   docker compose run --rm --entrypoint python agent-sandbox /app/audit_logger.py \
     --export-diag /var/log/agent-sandbox/audit.jsonl \
     --security-log /var/log/agent-sandbox/security.jsonl

   # Or on the host using the project virtualenv (saving to diag.json)
   ../../.venv/bin/python ../audit_logger.py \
     --export-diag ./logs/audit.jsonl \
     --security-log ./logs/security.jsonl \
     --out ./logs/diag.json
   ```
   `--export-diag` runs offline SHA-256 chain verification, summarizes event counts and runtime posture (Python version, sandbox mode, active `MCP_EXTRA_BLOCKED_PATHS`, configured provider/model without secrets), and scrubs API keys, Bearer tokens, and credentials across every field.
2. **Or Paste Raw Logs Directly:** Because `audit.jsonl` and `security.jsonl` automatically redact `LLM_API_KEY` and sensitive tokens at write time, you can also attach or paste those files directly in your support thread.
