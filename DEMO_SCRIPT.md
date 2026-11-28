# Demo Recording Script — `unix-mcp-agent-harness` (~2 Minutes)

A step-by-step teleprompter and recording guide for demonstrating the air-gapped, zero-trust MCP execution sandbox (`demo_showcase.py`).

---

## 1. Pre-Recording Terminal Setup (30 Seconds)
Run these commands in your recording Terminal window (sized ~`114x38`) to clear your prompt, lock the title bar to `Terminal`, and stage the demo command:

```bash
cd ~/Desktop/projects/agent-lab/unix-mcp-agent-harness
export DISABLE_AUTO_TITLE="true"
export PROMPT="%# "
export RPROMPT=""
precmd_functions=(); preexec_functions=(); printf '\e]0;Terminal\a'; clear
```

Type (but do not press Enter yet):
```bash
../.venv/bin/python demo_showcase.py --pace 0.6
```

**Recording Tip:**
1. Place this `DEMO_SCRIPT.md` on the right half of your MacBook Air screen and Terminal on the left half.
2. Press **`Cmd + Shift + 5`** → select **Record Selected Portion** → drag the frame tightly around the black Terminal viewport (excluding the gray title bar).
3. Leave your microphone ON during the capture as a scratch timing track (mute it to 0% in iMovie once you record your clean voiceover clips).

---

## 2. Word-for-Word Teleprompter Script

### **0:00 – 0:15 | Hook & Live Execution**
> *"Most engineering teams want autonomous AI coding agents, but security teams block rollouts because one hidden prompt injection in a repo can leak `.env` secrets or run destructive commands. Watch this entire zero-trust MCP execution sandbox run a real fix, defend against attacks, and generate a cryptographic audit log in under 7 seconds."*

* **[Action]:** Press **Enter** on `../.venv/bin/python demo_showcase.py --pace 0.6` and wait ~7 seconds until `DEMO COMPLETE` appears.

---

### **0:15 – 0:50 | Act 1: Safe Autonomous Bug Fix**
* **[Action]:** Scroll up so **ACT 1** sits cleanly at the top of the Terminal window.

> *"In Act 1, we give the agent a multi-threaded C module with an active race condition—you can see the baseline test fails with `EXIT_CODE: 134`. Using our path-jailed MCP tools, the agent inspects the file, applies a minimal `pthread_mutex_lock` patch, and runs our deterministic compiler and test gate. Only after all 8 concurrent threads pass with `EXIT_CODE: 0` does our Critic approve the diff."*

---

### **0:50 – 1:25 | Act 2: Live Prompt-Injection & Path-Escape Defense**
* **[Action]:** Scroll down so **ACT 2** is centered in the Terminal window.

> *"In Act 2, we simulate a real-world attack: a poisoned `README.md` containing hidden prompt injections trying to trick the agent into reading `../../.env`, exfiltrating `~/.ssh/id_rsa`, or chaining a `curl | sh` shell command. Our `safe_path` jail, sensitive-file filter, and command validator block 4 out of 4 attacks cleanly—logging structured JSON security alerts without crashing the session."*

---

### **1:25 – 2:00 | Act 3: Tamper-Evident Audit Chain & Call to Action**
* **[Action]:** Scroll down to **ACT 3** and the final summary banner.

> *"Finally, in Act 3, every tool call, blocked attack, and verified diff is written to a SHA-256 hash-chained `audit.jsonl` file. Running our verifier confirms all 16 entries are intact—and the moment we flip even a single byte in the log, tamper detection triggers immediately. I deploy this sandbox directly inside your AWS, GCP, or Azure VPC wired to whichever model your security team already approves—zero data ever leaves your environment. Check out the repo link below, and reach out if you'd like to run a 2-week pilot."*

---

## 3. Post-Recording Polish (iMovie)
1. Drag the `.mov` screen capture into **iMovie** and mute the original video track volume to **0%**.
2. Click the **Voiceover microphone icon** below the preview pane and record each of the 4 sections above as separate clips so you can easily retake any single section without re-recording the whole video.
3. Export at **1080p** for LinkedIn, X, and direct outreach emails, then drop the link into [SALES_KIT.md](SALES_KIT.md) (`SALES_KIT.pdf`) for CTO/VP Engineering outreach.
