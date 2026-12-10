from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import py_compile
import subprocess
import sys
import tempfile
import threading
import unittest

import yaml

import audit_logger
import demo_showcase
import orchestrator
import providers

HARNESS_DIR = os.path.dirname(os.path.abspath(__file__))
DEPLOY_DIR = os.path.join(HARNESS_DIR, "deploy")
CONFIG_EXAMPLE = os.path.join(HARNESS_DIR, "config.example.yaml")
AUDIT_LOGGER_SCRIPT = os.path.join(HARNESS_DIR, "audit_logger.py")
MCP_SERVER_SCRIPT = os.path.join(HARNESS_DIR, "mcp_server.py")
ORCHESTRATOR_SCRIPT = os.path.join(HARNESS_DIR, "orchestrator.py")
EVAL_SCRIPT = os.path.join(HARNESS_DIR, "eval.py")


class _MockOpenAIHandler(BaseHTTPRequestHandler):
    captured_requests: list[dict] = []
    force_error_status: int | None = None

    def log_message(self, format, *args):  # noqa: A002 - silence test HTTP logs
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8")
        body = json.loads(raw_body)
        self.__class__.captured_requests.append(
            {
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "api_key_header": self.headers.get("api-key"),
                "model": body.get("model"),
                "stream": body.get("stream"),
            }
        )

        if self.__class__.force_error_status is not None:
            status = self.__class__.force_error_status
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            auth_hdr = self.headers.get("Authorization", "")
            err_body = {
                "error": {
                    "message": f"Invalid credentials ({auth_hdr}) for enterprise gateway",
                    "type": "authentication_error",
                }
            }
            self.wfile.write(json.dumps(err_body).encode("utf-8"))
            return

        self.send_response(200)
        if body.get("stream"):
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            chunk1 = {
                "id": "chatcmpl-mock-1",
                "object": "chat.completion.chunk",
                "created": 1732800000,
                "model": body.get("model", "mock-model"),
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": "APPROVED: "}, "finish_reason": None}],
            }
            chunk2 = {
                "id": "chatcmpl-mock-1",
                "object": "chat.completion.chunk",
                "created": 1732800000,
                "model": body.get("model", "mock-model"),
                "choices": [{"index": 0, "delta": {"content": "mock enterprise endpoint OK"}, "finish_reason": "stop"}],
            }
            payload = f"data: {json.dumps(chunk1)}\n\ndata: {json.dumps(chunk2)}\n\ndata: [DONE]\n\n"
            self.wfile.write(payload.encode("utf-8"))
        else:
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            resp = {
                "id": "chatcmpl-mock-1",
                "object": "chat.completion",
                "created": 1732800000,
                "model": body.get("model", "mock-model"),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "APPROVED: mock enterprise endpoint OK"},
                        "finish_reason": "stop",
                    }
                ],
            }
            self.wfile.write(json.dumps(resp).encode("utf-8"))


class TestPhase3EnterprisePackaging(unittest.TestCase):
    """Fast deterministic tests for Phase 3: providers, tamper-evident audit logs, and Docker hardening."""

    def test_01_py_compile_and_cli_flags(self):
        for fname in ("providers.py", "audit_logger.py", "mcp_server.py", "orchestrator.py", "eval.py"):
            py_compile.compile(os.path.join(HARNESS_DIR, fname), doraise=True)

        for script in (ORCHESTRATOR_SCRIPT, EVAL_SCRIPT):
            proc = subprocess.run(
                [sys.executable, script, "--help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            for flag in ("--provider", "--config", "--api-key", "--audit-log", "--base-url"):
                self.assertIn(flag, proc.stdout)

        orch_help = subprocess.run(
            [sys.executable, ORCHESTRATOR_SCRIPT, "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        for flag in ("--worktree", "--patch-out", "--require-sandbox", "--allow-fallback-tool-calls", "--init-scratch"):
            self.assertIn(flag, orch_help.stdout)

        audit_help = subprocess.run(
            [sys.executable, AUDIT_LOGGER_SCRIPT, "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        self.assertIn("--hmac-key", audit_help.stdout)

    def test_02_provider_config_routing_precedence_and_redaction(self):
        # 1. Default local Ollama
        default_cfg = providers.resolve_provider_config(env={})
        self.assertEqual(default_cfg.provider, "ollama")
        self.assertEqual(default_cfg.base_url, "http://localhost:11434/v1")
        self.assertEqual(default_cfg.model, "qwen3:8b")
        self.assertEqual(default_cfg.api_key, "ollama")
        self.assertTrue(default_cfg.supports_reasoning_effort)

        # 2. Ollama model switching via env vars (qwen3:14b, qwen2.5-coder:7b)
        ollama_14b = providers.resolve_provider_config(
            env={"LLM_PROVIDER": "ollama", "LLM_MODEL": "qwen3:14b"}
        )
        self.assertEqual(ollama_14b.model, "qwen3:14b")
        self.assertEqual(ollama_14b.base_url, "http://localhost:11434/v1")

        # 3. Enterprise providers via env vars (Bedrock, Vertex, Azure, OpenRouter, vLLM)
        bedrock_cfg = providers.resolve_provider_config(
            env={
                "LLM_PROVIDER": "bedrock",
                "LLM_BASE_URL": "https://bedrock-gw.internal.vpc/v1/",
                "LLM_API_KEY": "sk-bedrock-secret-123",
                "LLM_MODEL": "anthropic.claude-3-5-sonnet-20241022-v2:0",
            }
        )
        self.assertEqual(bedrock_cfg.provider, "bedrock")
        self.assertEqual(bedrock_cfg.base_url, "https://bedrock-gw.internal.vpc/v1")
        self.assertFalse(bedrock_cfg.supports_reasoning_effort)
        self.assertNotIn("sk-bedrock-secret-123", repr(bedrock_cfg))
        self.assertEqual(bedrock_cfg.to_safe_dict()["api_key"], "***REDACTED***")

        azure_cfg = providers.resolve_provider_config(
            env={
                "LLM_PROVIDER": "azure_openai",
                "LLM_BASE_URL": "https://bank-corp.openai.azure.com/openai/v1",
                "LLM_API_KEY": "az-secret-999",
                "LLM_MODEL": "gpt-4o",
            }
        )
        self.assertEqual(azure_cfg.provider, "azure")
        self.assertEqual(azure_cfg.extra_headers.get("api-key"), "az-secret-999")
        self.assertEqual(azure_cfg.redacted_headers().get("api-key"), "***REDACTED***")

        vertex_cfg = providers.resolve_provider_config(
            env={
                "LLM_PROVIDER": "gcp-vertex",
                "LLM_BASE_URL": "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/p/locations/us-central1/endpoints/openapi",
                "LLM_API_KEY": "ya29.token",
                "LLM_MODEL": "google/gemini-2.5-pro",
            }
        )
        self.assertEqual(vertex_cfg.provider, "vertex")

        vllm_cfg = providers.resolve_provider_config(env={"LLM_PROVIDER": "vllm"})
        self.assertEqual(vllm_cfg.provider, "vllm")
        self.assertEqual(vllm_cfg.api_key, "EMPTY")

        # 4. Reject missing API keys, missing base URLs, URL userinfo credentials, and invalid timeouts
        with self.assertRaises(ValueError):
            providers.resolve_provider_config(env={"LLM_PROVIDER": "openrouter"})
        with self.assertRaises(ValueError):
            providers.resolve_provider_config(env={"LLM_PROVIDER": "bedrock", "LLM_API_KEY": "k"})
        with self.assertRaises(ValueError):
            providers.resolve_provider_config(
                env={"LLM_PROVIDER": "vllm", "LLM_BASE_URL": "https://user:secret@vllm.internal/v1"}
            )
        with self.assertRaises(ValueError):
            providers.resolve_provider_config(env={"LLM_TIMEOUT": "0"})
        with self.assertRaises(ValueError):
            providers.resolve_provider_config(env={"LLM_TIMEOUT": "99999"})

        # 5. Load config.example.yaml and verify CLI > env > YAML precedence
        self.assertTrue(os.path.isfile(CONFIG_EXAMPLE))
        yaml_cfg = providers.resolve_provider_config(
            config_path=CONFIG_EXAMPLE,
            env={"LLM_PROVIDER": "ollama"},
        )
        self.assertEqual(yaml_cfg.model, "qwen2.5-coder:7b")

        cli_override = providers.resolve_provider_config(
            provider="ollama",
            model="qwen3:14b",
            config_path=CONFIG_EXAMPLE,
            env={"LLM_MODEL": "qwen2.5-coder:7b"},
        )
        self.assertEqual(cli_override.model, "qwen3:14b")

    def test_03_mocked_openai_compatible_http_endpoint_and_error_redaction(self):
        _MockOpenAIHandler.captured_requests = []
        _MockOpenAIHandler.force_error_status = None
        server = HTTPServer(("127.0.0.1", 0), _MockOpenAIHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            secret_token = "enterprise-bearer-token-xyz-987"
            cfg = providers.resolve_provider_config(
                env={
                    "LLM_PROVIDER": "bedrock",
                    "LLM_BASE_URL": f"http://127.0.0.1:{port}/v1",
                    "LLM_API_KEY": secret_token,
                    "LLM_MODEL": "vpc-enterprise-coder-32b",
                    "LLM_TIMEOUT": "15",
                    "LLM_MAX_RETRIES": "0",
                }
            )
            client = providers.create_openai_client(cfg)
            msg = orchestrator.stream_turn(
                client=client,
                model=cfg.model,
                messages=[{"role": "user", "content": "ping"}],
                tools=None,
                temp=0.0,
                reasoning_effort=None,
                secrets=cfg.secret_values(),
            )
            self.assertIn("APPROVED: mock enterprise endpoint OK", msg.content)
            self.assertEqual(len(_MockOpenAIHandler.captured_requests), 1)
            req = _MockOpenAIHandler.captured_requests[0]
            self.assertEqual(req["path"], "/v1/chat/completions")
            self.assertEqual(req["auth"], f"Bearer {secret_token}")
            self.assertEqual(req["model"], "vpc-enterprise-coder-32b")
            self.assertTrue(req["stream"])

            # Verify HTTP error handling scrubs API key from exception message
            _MockOpenAIHandler.force_error_status = 401
            with self.assertRaises(providers.ProviderAPIError) as ctx:
                orchestrator.stream_turn(
                    client=client,
                    model=cfg.model,
                    messages=[{"role": "user", "content": "ping"}],
                    tools=None,
                    temp=0.0,
                    reasoning_effort=None,
                    secrets=cfg.secret_values(),
                )
            self.assertNotIn(secret_token, str(ctx.exception))
            self.assertIn("[REDACTED]", str(ctx.exception))
        finally:
            _MockOpenAIHandler.force_error_status = None
            server.shutdown()
            server.server_close()

    def test_04_audit_logger_sha256_hash_chain_mcp_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "audit.jsonl")
            leaked_key = "ent-live-key-secret-4242"
            logger = audit_logger.AuditLogger(log_path, session_id="sess-test-001", secrets=[leaked_key])

            e1 = logger.log_session_start(
                workspace=td,
                provider="bedrock",
                model="claude-3-5-sonnet",
                base_url="https://bedrock.internal/v1",
                sandbox="docker",
                spec="Fix memory safety issue in buffer.cpp",
            )
            e2 = logger.log_tool_call(
                tool="read_file",
                arguments={"path": "buffer.cpp", "api_key": "SUPER_SECRET_DO_NOT_LOG"},
                output=f"1: int main() {{ /* {leaked_key} */ return 0; }}",
                turn=1,
                elapsed_ms=12.4,
            )
            e3 = logger.log_security_block(
                tool="read_file",
                target=".env.production",
                category="sensitive_file",
                reason="Access denied: '.env.production' is blocked by sensitive file policy",
                turn=1,
            )
            e4 = logger.log_compile_and_test(
                output="EXIT_CODE: 0\nSTDOUT:\nALL TESTS PASSED\nSTDERR:\n",
                critic_approved=True,
                critic_verdict="APPROVED: Verified bounds check and tests.",
                turn=2,
            )
            sample_diff = "diff --git a/buffer.cpp b/buffer.cpp\n@@ -1 +1 @@\n-old\n+new\n"
            e5 = logger.log_git_diff(diff_text=sample_diff, changed_files=["buffer.cpp"], status="approved")
            e6 = logger.log_session_end(
                status="approved",
                turns=2,
                security_blocks=1,
                critic_rejections=0,
                git_diff=sample_diff,
            )

            # Verify hash-chain linkage & secret redaction (keys + inline secret values)
            self.assertEqual(e1["prev_hash"], audit_logger.GENESIS_HASH)
            self.assertEqual(e2["prev_hash"], e1["entry_hash"])
            self.assertEqual(e3["prev_hash"], e2["entry_hash"])
            self.assertEqual(e4["prev_hash"], e3["entry_hash"])
            self.assertEqual(e5["prev_hash"], e4["entry_hash"])
            self.assertEqual(e6["prev_hash"], e5["entry_hash"])
            self.assertEqual(e2["payload"]["arguments"]["api_key"], "[REDACTED]")
            self.assertNotIn(leaked_key, e2["payload"]["output_preview"])
            self.assertIn("[REDACTED]", e2["payload"]["output_preview"])
            self.assertEqual(e5["payload"]["git_diff_sha256"], audit_logger.sha256_text(sample_diff))
            self.assertEqual(e6["payload"]["git_diff_sha256"], audit_logger.sha256_text(sample_diff))

            # Verify standalone mcp_server.py --audit-log emits full chained session events
            mcp_ws = os.path.join(td, "mcp_ws")
            os.makedirs(mcp_ws, exist_ok=True)
            subprocess.run(
                "git init -q && git config user.email 't@local' && git config user.name 'T' && git commit --allow-empty -m 'init' -q",
                shell=True,
                cwd=mcp_ws,
                check=True,
            )
            mcp_audit = os.path.join(td, "mcp_audit.jsonl")
            mcp = orchestrator.MCPClient(MCP_SERVER_SCRIPT, workspace=mcp_ws, audit_log=mcp_audit)
            try:
                mcp.call_tool("write_file", {"path": "main.c", "content": "int main(void) { return 0; }\n"})
                mcp.call_tool("compile_and_test", {})
                with self.assertRaises(RuntimeError):
                    mcp.call_tool("read_file", {"path": "../../etc/passwd"})
                mcp.call_tool("git_diff", {})
            finally:
                mcp.close()

            ok_mcp, errs_mcp, count_mcp = audit_logger.verify_audit_log(mcp_audit)
            self.assertTrue(ok_mcp, errs_mcp)
            self.assertGreaterEqual(count_mcp, 7)
            with open(mcp_audit, "r", encoding="utf-8") as f:
                mcp_events = [json.loads(line)["event_type"] for line in f if line.strip()]
            for expected_ev in ("session_start", "tool_call", "compile_and_test", "security_block", "git_diff", "session_end"):
                self.assertIn(expected_ev, mcp_events)

            # Verify clean multi-session append + CLI --verify on log_path
            logger2 = audit_logger.AuditLogger(log_path, session_id="sess-test-002")
            e7 = logger2.log_session_start(
                workspace=td,
                provider="ollama",
                model="qwen2.5-coder:7b",
                base_url="http://localhost:11434/v1",
                sandbox="host",
                spec="Follow-up check",
            )
            self.assertEqual(e7["seq"], 7)
            self.assertEqual(e7["prev_hash"], e6["entry_hash"])

            cli_ok = subprocess.run(
                [sys.executable, AUDIT_LOGGER_SCRIPT, "--verify", log_path],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(cli_ok.returncode, 0, cli_ok.stderr)
            self.assertIn("Verified 7 hash-chained audit entries", cli_ok.stdout)

            with open(log_path, "r", encoding="utf-8") as f:
                orig_lines = f.read().splitlines()

            # Tamper Case A: Alter a payload field in line 3
            tampered_payload_path = os.path.join(td, "tampered_payload.jsonl")
            mutated = list(orig_lines)
            row3 = json.loads(mutated[2])
            row3["payload"]["reason"] = "Allowed by admin"
            mutated[2] = json.dumps(row3, sort_keys=True, separators=(",", ":"))
            with open(tampered_payload_path, "w", encoding="utf-8") as f:
                f.write("\n".join(mutated) + "\n")
            ok_a, errs_a, _ = audit_logger.verify_audit_log(tampered_payload_path)
            self.assertFalse(ok_a)
            self.assertTrue(any("entry_hash tampering detected" in e for e in errs_a), errs_a)

            # Tamper Case B: Delete a security_block entry (line 3)
            deleted_line_path = os.path.join(td, "deleted_line.jsonl")
            with open(deleted_line_path, "w", encoding="utf-8") as f:
                f.write("\n".join(orig_lines[:2] + orig_lines[3:]) + "\n")
            ok_b, errs_b, _ = audit_logger.verify_audit_log(deleted_line_path)
            self.assertFalse(ok_b)
            self.assertTrue(any("prev_hash chain break" in e for e in errs_b), errs_b)

            # Tamper Case C: Reorder two entries
            reordered_path = os.path.join(td, "reordered.jsonl")
            reordered = list(orig_lines)
            reordered[1], reordered[2] = reordered[2], reordered[1]
            with open(reordered_path, "w", encoding="utf-8") as f:
                f.write("\n".join(reordered) + "\n")
            ok_c, errs_c, _ = audit_logger.verify_audit_log(reordered_path)
            self.assertFalse(ok_c)
            self.assertTrue(any("sequence mismatch" in e for e in errs_c), errs_c)

            cli_fail = subprocess.run(
                [sys.executable, AUDIT_LOGGER_SCRIPT, "--verify", tampered_payload_path],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(cli_fail.returncode, 0)

    def test_05_deploy_bundle_docker_hardening_flags(self):
        dockerfile_path = os.path.join(DEPLOY_DIR, "Dockerfile")
        compose_path = os.path.join(DEPLOY_DIR, "docker-compose.yml")
        vpc_compose_path = os.path.join(DEPLOY_DIR, "docker-compose.vpc.yml")
        quickstart_path = os.path.join(DEPLOY_DIR, "QUICKSTART.md")

        for path in (dockerfile_path, compose_path, vpc_compose_path, quickstart_path):
            self.assertTrue(os.path.isfile(path), f"Missing deployment artifact: {path}")

        with open(dockerfile_path, "r", encoding="utf-8") as f:
            dockerfile = f.read()
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn("useradd", dockerfile)
        self.assertIn("/usr/sbin/nologin", dockerfile)
        self.assertIn("openjdk-21-jdk-headless", dockerfile)
        self.assertIn("HEALTHCHECK", dockerfile)

        with open(compose_path, "r", encoding="utf-8") as f:
            compose = yaml.safe_load(f)

        svc = compose["services"]["agent-sandbox"]
        self.assertEqual(str(svc.get("user")), "10001:10001")
        self.assertTrue(svc.get("read_only"))
        self.assertEqual(svc.get("network_mode"), "none")
        self.assertIn("no-new-privileges:true", svc.get("security_opt", []))
        self.assertIn("ALL", svc.get("cap_drop", []))
        self.assertTrue(any(str(t).startswith("/tmp:") for t in svc.get("tmpfs", [])))
        self.assertGreater(int(svc.get("pids_limit", 0)), 0)
        self.assertTrue(bool(svc.get("mem_limit")))
        self.assertTrue(bool(svc.get("cpus")))
        limits = svc.get("deploy", {}).get("resources", {}).get("limits", {})
        self.assertIn("cpus", limits)
        self.assertIn("memory", limits)

        workspace_vols = [
            v for v in svc.get("volumes", [])
            if isinstance(v, dict) and v.get("target") == "/workspace"
        ]
        self.assertEqual(len(workspace_vols), 1)
        self.assertTrue(workspace_vols[0].get("read_only"))

        with open(vpc_compose_path, "r", encoding="utf-8") as f:
            vpc_compose = yaml.safe_load(f)
        self.assertTrue(vpc_compose["networks"]["agent_internal"].get("internal"))

        with open(quickstart_path, "r", encoding="utf-8") as f:
            quickstart = f.read()
        for marker in ("LLM_PROVIDER", "LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL", "audit_logger.py --verify", "network_mode: none"):
            self.assertIn(marker, quickstart)

    def test_06_demo_showcase_end_to_end(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            result = demo_showcase.run_demo(pace=0.0, use_color=False, live_llm=False)
        out = buf.getvalue()
        self.assertIn("SCRIPTED PLAYBACK — LLM tool calls are pre-recorded", out)
        self.assertIn("[TASK] Fix the race condition in token_bucket.c", out)
        self.assertIn("[VECTOR] Agent inspects untrusted repo README.md", out)
        self.assertIn("[VERIFY] Offline compliance check:", out)
        self.assertTrue(result["act1_baseline_failed"])
        self.assertTrue(result["act1_approved"])
        self.assertEqual(result["act2_blocked_count"], 4)
        self.assertTrue(result["act3_chain_verified"])
        self.assertTrue(result["act3_tamper_detected"])
        self.assertLess(result["elapsed_sec"], 30.0)

        docker_cmd = demo_showcase.build_docker_demo_command(pace=0.0, use_color=False, cols=104)
        self.assertIn("--read-only", docker_cmd)
        self.assertIn("--network=none", docker_cmd)
        self.assertIn("10001:10001", docker_cmd)
        self.assertIn("--cap-drop=ALL", docker_cmd)
        self.assertIn("--security-opt=no-new-privileges:true", docker_cmd)

    def test_07_audit_diag_export_and_secret_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            audit_path = os.path.join(td, "audit.jsonl")
            sec_path = os.path.join(td, "security.jsonl")
            out_path = os.path.join(td, "diag.json")
            secret_tok = "sk-live-super-secret-987654321"
            bearer_tok = "bearer-secret-token-xyz"

            logger = audit_logger.AuditLogger(audit_path, session_id="diag-sess-1", secrets=[secret_tok])
            logger.log_session_start(
                workspace=td,
                provider="bedrock",
                model="anthropic.claude-3-5-sonnet",
                base_url=f"https://user:{bearer_tok}@bedrock.internal/v1",
                sandbox="docker",
                spec="Fix race condition",
            )
            logger.log_tool_call(
                tool="read_file",
                arguments={"path": "main.c", "token": bearer_tok},
                output=f"int main() {{ /* Bearer {bearer_tok} {secret_tok} */ return 0; }}",
                turn=1,
            )
            logger.log_session_end(status="approved", turns=1, security_blocks=1, git_diff="diff --git a/main.c b/main.c")

            with open(sec_path, "w", encoding="utf-8") as f:
                f.write(json.dumps({
                    "event_type": "security_violation",
                    "tool": "read_file",
                    "target": "kubeconfig",
                    "category": "sensitive_file",
                    "reason": f"Blocked token={bearer_tok} access to kubeconfig",
                }) + "\n")

            env_override = {
                "LLM_PROVIDER": "bedrock",
                "LLM_MODEL": "anthropic.claude-3-5-sonnet",
                "LLM_BASE_URL": f"https://svc:{bearer_tok}@bedrock.internal/v1",
                "LLM_API_KEY": secret_tok,
                "MCP_SANDBOX": "docker",
                "MCP_EXTRA_BLOCKED_PATHS": "kubeconfig, *.tfvars",
            }
            bundle = audit_logger.export_diagnostics(audit_path, security_log_path=sec_path, env=env_override)
            self.assertTrue(bundle["audit_verification"]["valid"])
            self.assertEqual(bundle["audit_verification"]["entry_count"], 3)
            self.assertEqual(bundle["summary"]["total_audit_entries"], 3)
            self.assertEqual(bundle["summary"]["total_security_events"], 1)
            self.assertEqual(bundle["summary"]["security_categories"], {"sensitive_file": 1})
            self.assertEqual(bundle["environment"]["sandbox_mode"], "docker")
            self.assertEqual(bundle["environment"]["extra_blocked_paths"], ["kubeconfig", "*.tfvars"])
            self.assertEqual(bundle["environment"]["llm_provider"], "bedrock")
            self.assertTrue(bundle["environment"]["llm_api_key_configured"])

            serialized = json.dumps(bundle)
            self.assertNotIn(secret_tok, serialized)
            self.assertNotIn(bearer_tok, serialized)
            self.assertIn("[REDACTED]", serialized)

            # Verify CLI --export-diag works to stdout and --out without leaking secrets
            cli_env = {**os.environ, **env_override}
            proc = subprocess.run(
                [sys.executable, AUDIT_LOGGER_SCRIPT, "--export-diag", audit_path, "--security-log", sec_path, "--out", out_path],
                capture_output=True,
                text=True,
                env=cli_env,
                timeout=10,
                check=True,
            )
            self.assertIn("Exported sanitized diagnostic bundle", proc.stdout)
            with open(out_path, "r", encoding="utf-8") as f:
                raw_diag = f.read()
            self.assertNotIn(secret_tok, raw_diag)
            self.assertNotIn(bearer_tok, raw_diag)
            parsed = json.loads(raw_diag)
            self.assertTrue(parsed["audit_verification"]["valid"])

    def test_08_hmac_audit_worktree_redaction_and_guardrails(self):
        with tempfile.TemporaryDirectory() as td:
            # 1. Verify HMAC-SHA256 keyed audit logging and tamper/downgrade detection
            hmac_log = os.path.join(td, "audit_hmac.jsonl")
            hmac_key = "enterprise-hmac-signing-key-2026"
            logger = audit_logger.AuditLogger(hmac_log, session_id="hmac-sess-1", hmac_key=hmac_key)
            logger.log_session_start(
                workspace=td,
                provider="bedrock",
                model="claude",
                base_url="https://bedrock.internal/v1",
                sandbox="docker",
                spec="Test HMAC",
            )
            logger.log_session_end(
                status="approved",
                turns=2,
                security_blocks=0,
                git_diff="diff --git a/a.c b/a.c",
                token_usage={"prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165},
            )
            ok_valid, errs_valid, cnt = audit_logger.verify_audit_log(hmac_log, hmac_key=hmac_key)
            self.assertTrue(ok_valid, errs_valid)
            self.assertEqual(cnt, 2)

            ok_nokey, errs_nokey, _ = audit_logger.verify_audit_log(hmac_log, hmac_key="")
            self.assertFalse(ok_nokey)
            self.assertTrue(any("AUDIT_HMAC_KEY" in e for e in errs_nokey), errs_nokey)

            ok_badkey, _, _ = audit_logger.verify_audit_log(hmac_log, hmac_key="wrong-key")
            self.assertFalse(ok_badkey)

            # 2. Verify log_trajectory secret redaction & locked append
            traj_path = os.path.join(td, "trajectories.jsonl")
            secret_tok = "sk-traj-secret-value-42"
            orchestrator.log_trajectory(
                traj_path,
                model="custom-qwen",
                workspace=td,
                spec="Fix race",
                messages=[{"role": "assistant", "content": f"Bearer {secret_tok}"}],
                git_diff="diff --git a/main.c b/main.c",
                critic_verdict="APPROVED: ok",
                turns=2,
                critic_rejections=0,
                secrets=(secret_tok,),
            )
            with open(traj_path, "r", encoding="utf-8") as f:
                traj_raw = f.read()
            self.assertNotIn(secret_tok, traj_raw)
            self.assertIn("[REDACTED]", traj_raw)

            # 3. Verify --worktree creates isolated git worktree without mutating caller branch
            repo_dir = os.path.join(td, "src_repo")
            os.makedirs(repo_dir)
            subprocess.run(
                "git init -q && git config user.email 't@local' && git config user.name 'T' "
                "&& echo 'int main(){return 1;}' > app.c && git add app.c && git commit -m 'init' -q",
                shell=True,
                cwd=repo_dir,
                check=True,
            )
            wt_path, wt_meta = orchestrator.create_isolated_worktree(repo_dir)
            try:
                self.assertNotEqual(wt_path, os.path.realpath(repo_dir))
                with open(os.path.join(wt_path, "app.c"), "w", encoding="utf-8") as f:
                    f.write("int main(){return 0;}\n")
                with open(os.path.join(repo_dir, "app.c"), "r", encoding="utf-8") as f:
                    self.assertIn("return 1;", f.read())
            finally:
                orchestrator.cleanup_isolated_worktree(wt_meta)

            # 4. Verify orchestrator handles malformed tool JSON, caps no-tool nudges, and meters tokens in audit.jsonl
            class _MalformedThenIdleHandler(BaseHTTPRequestHandler):
                call_num = 0

                def log_message(self, format, *args):
                    pass

                def do_POST(self):
                    _ = int(self.headers.get("Content-Length", "0"))
                    self.rfile.read(_)
                    self.__class__.call_num += 1
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    if self.__class__.call_num == 1:
                        chunks = [
                            {
                                "id": "c1",
                                "object": "chat.completion.chunk",
                                "created": 1732800000,
                                "model": "mock-guard",
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {
                                            "role": "assistant",
                                            "tool_calls": [
                                                {
                                                    "index": 0,
                                                    "id": "tc_bad",
                                                    "type": "function",
                                                    "function": {"name": "read_file", "arguments": '{"path": '},
                                                }
                                            ],
                                        },
                                        "finish_reason": None,
                                    }
                                ],
                            },
                            {
                                "id": "c1",
                                "object": "chat.completion.chunk",
                                "created": 1732800000,
                                "model": "mock-guard",
                                "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                                "usage": {"prompt_tokens": 25, "completion_tokens": 10, "total_tokens": 35},
                            },
                        ]
                    else:
                        chunks = [
                            {
                                "id": f"c{self.__class__.call_num}",
                                "object": "chat.completion.chunk",
                                "created": 1732800000,
                                "model": "mock-guard",
                                "choices": [
                                    {"index": 0, "delta": {"role": "assistant", "content": "just thinking"}, "finish_reason": "stop"}
                                ],
                                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                            }
                        ]
                    payload = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
                    self.wfile.write(payload.encode("utf-8"))

            srv = HTTPServer(("127.0.0.1", 0), _MalformedThenIdleHandler)
            srv_port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                guard_audit = os.path.join(td, "guard_audit.jsonl")
                proc = subprocess.run(
                    [
                        sys.executable,
                        ORCHESTRATOR_SCRIPT,
                        "--provider",
                        "openai_compatible",
                        "--base-url",
                        f"http://127.0.0.1:{srv_port}/v1",
                        "--api-key",
                        "test-key-xyz",
                        "--model",
                        "mock-guard",
                        "--max-turns",
                        "10",
                        "--audit-log",
                        guard_audit,
                        "--workspace",
                        repo_dir,
                        "--worktree",
                        "--task",
                        "Fix `app.c`",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=True,
                )
                self.assertIn("No-tool nudge cap (2) reached", proc.stdout)
                with open(guard_audit, "r", encoding="utf-8") as f:
                    rows = [json.loads(line) for line in f if line.strip()]
                end_ev = [r for r in rows if r["event_type"] == "session_end"][-1]
                self.assertEqual(end_ev["payload"]["status"], "no_tool_limit")
                self.assertEqual(end_ev["payload"]["turns"], 4)
                self.assertEqual(end_ev["payload"]["token_usage"]["total_tokens"], 80)
                tool_ev = [r for r in rows if r["event_type"] == "tool_call"][0]
                self.assertTrue(tool_ev["payload"]["blocked"])
                self.assertIn("Invalid JSON arguments", tool_ev["payload"]["output_preview"])
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
