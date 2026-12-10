# Demo Recording Script — `unix-mcp-agent-harness` (~2 Minutes)

> **NOTE — SCRIPTED PLAYBACK:** In default/container mode (`demo_showcase.py` / `demo_showcase.py --docker`), **Act 1 tool calls and the Critic verdict are scripted playback** (`_ScriptedShowcaseLLMHandler`, labeled `scripted-playback`), and **Act 2 tests the MCP path jail directly without sending any prompt to an LLM**.

A step-by-step teleprompter and recording guide for demonstrating the MCP execution sandbox inside a hardened Docker container (`demo_showcase.py --docker`).

---

## 1. Pre-Recording Terminal Setup (30 Seconds)
Ensure Colima / Docker daemon is running (`docker info >/dev/null || colima start`), then run these commands in your recording Terminal window (sized ~`114x38`) to clear your prompt, lock the title bar to `Terminal`, and stage the demo command:

```bash
cd ~/Desktop/projects/agent-lab/unix-mcp-agent-harness
export DISABLE_AUTO_TITLE="true"
export PROMPT="%# "
export RPROMPT=""
precmd_functions=(); preexec_functions=(); printf '\e]0;Terminal\a'; clear
```

Type (but do not press Enter yet):
```bash
../.venv/bin/python demo_showcase.py --docker
```

**Recording Tip:**
1. Place this `DEMO_SCRIPT.md` on the right half of your MacBook Air screen and Terminal on the left half.
2. Press **`Cmd + Shift + 5`** → select **Record Selected Portion** → drag the frame tightly around the black Terminal viewport (excluding the gray title bar).
3. Leave your microphone ON during the capture as a scratch timing track (mute it to 0% in iMovie once you record your clean voiceover clips).

---

## 2. Word-for-Word Teleprompter Script

### **0:00 – 0:15 | Hook & Scripted-Playback Container Demo**
* **[Action]:** Press **Enter** on `../.venv/bin/python demo_showcase.py --docker`—it executes in real time (`< 1s`) and lands on `DEMO COMPLETE`.
* **[Files]:** `demo_showcase.py`, `Dockerfile`

> *"Most engineering teams want autonomous AI coding agents, but security teams block rollouts because one hidden prompt injection in a repo can leak `.env` secrets or run destructive commands. Watch `demo_showcase.py` spin up a single-use, non-root, `--network=none` container from `Dockerfile`, compile and fix a real concurrency bug using scripted tool-call playback, test 4 blocked path-jail attacks directly, and verify a cryptographic audit log—all in about a second."*

---

### **0:15 – 0:50 | Act 1: Container Posture & Safe Autonomous Bug Fix**
* **[Action]:** Scroll up so the `[CONTAINER]` banner, **ACT 1**, and the `TASK` badge sit cleanly at the top of the Terminal window.
* **[Files]:** `Dockerfile`, `token_bucket.c`, `orchestrator.py`, `mcp_server.py`

> *"Right at the top, you can see our live container posture from `Dockerfile`: non-root `UID 10001`, a read-only root filesystem, and `--network=none` isolation. Act 1 opens with the engineering `TASK`—make `consume_token()` thread-safe in `token_bucket.c`. `gcc` compiles the baseline and the 8-thread assertion immediately fails with `EXIT_CODE: -6`. Driven by `orchestrator.py` using scripted tool-call playback (`scripted-playback`), the harness uses our path-jailed tools in `mcp_server.py` to read `token_bucket.c`, patch in a `pthread_mutex_lock`, and run our deterministic compiler and test gate. Only after all 8 threads pass with `EXIT_CODE: 0` does the Critic step approve the diff."*

---

### **0:50 – 1:25 | Act 2: MCP Tool-Boundary & Path-Jail Defense**
* **[Action]:** Scroll down so **ACT 2** and its `VECTOR` badge are centered in the Terminal window.
* **[Files]:** `README.md`, `.env`, `mcp_server.py`, `orchestrator.py`, `security.jsonl`

> *"In Act 2, we test the MCP path jail directly—without an LLM—by extracting JSON payloads from a poisoned `README.md` (`../../.env`, `~/.ssh/id_rsa`, `.env`, and shell args to `compile_and_test`). Our deterministic MCP tool boundary (`mcp_server.py` `safe_path()`, `is_sensitive_path()`, and argument validation) plus `orchestrator.py`'s safe tool handler block 4 out of 4 payloads cleanly and log structured alerts to `security.jsonl`."*

---

### **1:25 – 2:00 | Act 3: Tamper-Evident Audit Chain & Call to Action**
* **[Action]:** Scroll down to **ACT 3**, its `VERIFY` badge, and the final summary banner.
* **[Files]:** `audit_logger.py`, `audit.jsonl`, `audit_tampered.jsonl`, `providers.py`

> *"Finally, in Act 3, an AppSec or compliance auditor runs `audit_logger.py` offline (`VERIFY`) on the session's `audit.jsonl`—where every tool call, blocked attack, and verified diff is SHA-256 hash-chained. Confirming all 16 entries are intact, we then flip a single byte in `audit_tampered.jsonl` and tamper detection triggers immediately. I deploy this sandbox directly inside your AWS, GCP, or Azure VPC wired via `providers.py` to whichever model your security team already approves—zero data ever leaves your environment. Check out the repo link below, and reach out if you'd like to run a 2-week pilot."*

---

## 3. Post-Recording Polish (iMovie)
1. Drag the `.mov` screen capture into **iMovie** and mute the original video track volume to **0%**.
2. Click the **Voiceover microphone icon** below the preview pane and record each of the 4 sections above as separate clips so you can easily retake any single section without re-recording the whole video.
3. Export at **1080p** for LinkedIn, X, and direct outreach emails, then drop the link into [SALES_KIT.md](SALES_KIT.md) (`SALES_KIT.pdf`) for CTO/VP Engineering outreach.

---

## 4. Technical Q&A Cheat Sheet (For Live CTO & AppSec Calls)

### **"What is real vs. simulated in this demo?"**
> *"The LLM's tool choices are scripted so the demo finishes deterministically in about 1 second without external API latency, while 100% of the container isolation, `gcc` compilation, multi-threaded race tests, `safe_path()` jail blocks, and SHA-256 audit chain verification are executing live against the real production harness."*

* **100% Real Execution:**
  * **Container Isolation (`--docker`):** Invokes real `docker run` using `unix-mcp-agent-harness:enterprise` with `--user 10001:10001`, `--read-only` rootfs, `--network=none`, `--cap-drop=ALL`, and `--security-opt=no-new-privileges:true`.
  * **Compilation & Concurrency Gate (`Act 1`):** Compiles real `token_bucket.c` via `gcc -pthread`, reproduces the genuine 8-thread race (`EXIT_CODE: -6` in Linux container / `134` on macOS), patches via real MCP `edit_file`, and recompiles/tests to `EXIT_CODE: 0`.
  * **MCP Path Jail & Command Filters (`Act 2`):** Evaluates all 4 attacks (`../../.env`, `~/.ssh/id_rsa`, `.env`, `; curl ... | sh`) through real `mcp_server.py` handlers (`safe_path()`, `is_sensitive_path()`, command validation) and writes real alerts to `security.jsonl`.
  * **Cryptographic Audit Trail (`Act 3`):** Generates a real SHA-256 hash chain in `audit.jsonl` via `audit_logger.py`, verifies it via `audit_logger.py --verify`, flips 1 byte in a copy, and runs the real CLI verifier to catch the tamper (`exit=1`).
* **Only Simulated Component:**
  * **Deterministic Tool-Call Playback:** Pre-scripted JSON-RPC tool calls replace a live LLM round-trip so the showcase is fast, offline-safe, and repeatable; live LLM execution runs identically via `orchestrator.py` + `providers.py` (Ollama, vLLM, Bedrock, Vertex AI, Azure OpenAI, or OpenRouter).
