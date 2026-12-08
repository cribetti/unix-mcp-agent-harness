import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import unittest

import audit_packet
import eval as eval_harness
import generate_tasks
import harvest_rlvr
import maintenance_check
import mcp_server
import orchestrator
import recovery_snapshot
import rlvr_mlx

HARNESS_DIR = os.path.dirname(os.path.abspath(__file__))
MCP_SERVER = os.path.join(HARNESS_DIR, "mcp_server.py")
ORCHESTRATOR = os.path.join(HARNESS_DIR, "orchestrator.py")


class TestHarness(unittest.TestCase):
    def test_py_compile(self):
        for fname in (
            "mcp_server.py",
            "orchestrator.py",
            "rlvr_mlx.py",
            "eval.py",
            "generate_tasks.py",
            "harvest_rlvr.py",
            "audit_packet.py",
            "recovery_snapshot.py",
            "maintenance_check.py",
        ):
            py_compile.compile(os.path.join(HARNESS_DIR, fname), doraise=True)

    def test_mcp_stdio_initialize_tools_and_path_jail(self):
        with tempfile.TemporaryDirectory() as td:
            requests = "\n".join([
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                json.dumps({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "../../etc/passwd"}},
                }),
            ]) + "\n"

            proc = subprocess.run(
                [sys.executable, MCP_SERVER, "--workspace", td],
                input=requests,
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
            self.assertEqual(len(lines), 3)

            self.assertEqual(lines[0]["id"], 1)
            self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "unix-sandbox-mcp")

            self.assertEqual(lines[1]["id"], 2)
            tool_names = {t["name"] for t in lines[1]["result"]["tools"]}
            self.assertEqual(
                tool_names,
                {"find_files", "grep_search", "read_file", "edit_file", "write_file", "compile_and_test", "git_diff"},
            )

            self.assertEqual(lines[2]["id"], 3)
            self.assertEqual(lines[2]["error"]["code"], -32000)
            self.assertIn("escapes workspace", lines[2]["error"]["message"])

    def test_mcp_symlink_escape_blocked(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            secret = os.path.join(outside, "secret.txt")
            with open(secret, "w", encoding="utf-8") as f:
                f.write("top-secret\n")
            os.symlink(secret, os.path.join(td, "leak.txt"))

            mcp = orchestrator.MCPClient(MCP_SERVER, workspace=td)
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    mcp.call_tool("read_file", {"path": "leak.txt"})
                self.assertIn("escapes workspace", str(ctx.exception))
            finally:
                mcp.close()

    def test_mcp_client_non_destructive_workspace_and_tools(self):
        with tempfile.TemporaryDirectory() as td:
            sentinel = os.path.join(td, "keep_me.txt")
            with open(sentinel, "w", encoding="utf-8") as f:
                f.write("alpha\nbeta\ngamma\n")

            mcp = orchestrator.MCPClient(MCP_SERVER, workspace=td)
            try:
                self.assertIn("keep_me.txt", mcp.call_tool("find_files", {"pattern": "*.txt"}))
                self.assertIn("keep_me.txt", mcp.call_tool("find_files", {"pattern": "*.md *.txt"}))
                self.assertIn("keep_me.txt", mcp.call_tool("find_files", {"pattern": "*.nonexistent"}))
                self.assertIn("keep_me.txt:2:beta", mcp.call_tool("grep_search", {"query": "beta"}))
                self.assertIn("2: beta", mcp.call_tool("read_file", {"path": "keep_me.txt"}))

                edit_out = mcp.call_tool("edit_file", {"path": "keep_me.txt", "old_str": "beta", "new_str": "BETA"})
                self.assertIn("Edited keep_me.txt successfully", edit_out)
                self.assertIn("2: BETA", mcp.call_tool("read_file", {"path": "keep_me.txt"}))

                mcp.call_tool("write_file", {"path": "Indented.kt", "content": "fun f() {\n    val x = 1\n    val y = 2\n}\n"})
                indent_edit = mcp.call_tool(
                    "edit_file",
                    {"path": "Indented.kt", "old_str": "val x = 1\nval y = 2", "new_str": "val x = 10\nval y = 20"},
                )
                self.assertIn("Edited Indented.kt successfully", indent_edit)
                self.assertIn("    val x = 10", mcp.call_tool("read_file", {"path": "Indented.kt"}))

                mcp.call_tool("write_file", {"path": "sub/new.txt", "content": "hello\n"})
                self.assertTrue(os.path.exists(sentinel))
                self.assertTrue(os.path.exists(os.path.join(td, "sub", "new.txt")))
            finally:
                mcp.close()

    def test_mcp_git_diff_with_single_untracked_kt_file(self):
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(
                "git init -q && git config user.email 't@local' && git config user.name 'T' && git commit --allow-empty -m 'init' -q",
                shell=True,
                cwd=td,
                check=True,
            )
            mcp = orchestrator.MCPClient(MCP_SERVER, workspace=td)
            try:
                mcp.call_tool("write_file", {"path": "Main.kt", "content": "fun main() { println(\"hi\") }\n"})
                diff = mcp.call_tool("git_diff", {})
                self.assertIn("Main.kt", diff)
                self.assertIn("println", diff)
            finally:
                mcp.close()

    def test_agents_md_and_task_resolution(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "AGENTS.md"), "w", encoding="utf-8") as f:
                f.write("# Rules\nUse ReentrantLock.\n")
            task_file = os.path.join(td, "task.txt")
            with open(task_file, "w", encoding="utf-8") as f:
                f.write("Implement feature X\n")

            self.assertIn("Use ReentrantLock.", orchestrator.load_agents_md(td))
            self.assertEqual(orchestrator.load_agents_md(os.path.join(td, "missing")), "")
            self.assertEqual(orchestrator.resolve_task_spec(task_file, None), "Implement feature X")
            self.assertEqual(orchestrator.resolve_task_spec("inline spec", None), "inline spec")
            self.assertEqual(orchestrator.resolve_task_spec(None, "pos spec"), "pos spec")
            self.assertEqual(orchestrator.resolve_task_spec(None, None), orchestrator.DEFAULT_SPEC)

    def test_log_trajectory_jsonl(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "nested", "trajectories.jsonl")
            orchestrator.log_trajectory(
                log_path,
                model="qwen2.5-coder:7b",
                workspace=td,
                spec="Test spec",
                messages=[{"role": "user", "content": "Test spec"}],
                git_diff="diff --git a/a.kt b/a.kt",
                critic_verdict="APPROVED: looks good",
                turns=2,
                critic_rejections=0,
            )
            orchestrator.log_trajectory(
                log_path,
                model="qwen3:8b",
                workspace=td,
                spec="Test spec 2",
                messages=[{"role": "user", "content": "Test spec 2"}],
                git_diff="diff --git a/b.kt b/b.kt",
                critic_verdict="APPROVED: ok",
                turns=3,
                critic_rejections=1,
            )
            with open(log_path, "r", encoding="utf-8") as f:
                rows = [json.loads(line) for line in f.read().splitlines()]
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["model"], "qwen2.5-coder:7b")
            self.assertEqual(rows[0]["turns"], 2)
            self.assertIn("timestamp", rows[0])
            self.assertEqual(rows[1]["critic_rejections"], 1)

    def test_rlvr_mlx_export(self):
        with tempfile.TemporaryDirectory() as td:
            traj_path = os.path.join(td, "trajectories.jsonl")
            out_dir = os.path.join(td, "mlx_data")
            sample_msgs = [
                {"role": "system", "content": "You are a systems engineer."},
                {"role": "user", "content": "Write Main.kt"},
                {
                    "role": "assistant",
                    "content": '{"name": "write_file", "arguments": {"path": "Main.kt"}}',
                    "tool_calls": [
                        {"id": "c1", "type": "function", "function": {"name": "write_file", "arguments": "{\"path\": \"Main.kt\"}"}}
                    ],
                },
                {"role": "tool", "tool_call_id": "c1", "content": "Wrote Main.kt"},
            ]
            with open(traj_path, "w", encoding="utf-8") as f:
                # Legacy no-diff and submodule-only rows should be filtered out by default
                f.write(json.dumps({"spec": "legacy", "git_diff": "No changes.", "messages": sample_msgs}) + "\n")
                f.write(json.dumps({"spec": "submod", "git_diff": "diff --git a/sub b/sub\n-Subproject commit abc\n", "messages": sample_msgs}) + "\n")
                for i in range(3):
                    f.write(
                        json.dumps({
                            "spec": f"task {i}",
                            "git_diff": "diff --git a/Main.kt b/Main.kt\n@@ -0,0 +1 @@\n+fun main() {}\n",
                            "messages": sample_msgs,
                        }) + "\n"
                    )

            n_train, n_valid = rlvr_mlx.export_mlx_dataset(traj_path, out_dir, val_split=0.2)
            self.assertEqual((n_train, n_valid), (2, 1))
            with open(os.path.join(out_dir, "train.jsonl"), "r", encoding="utf-8") as f:
                row = json.loads(f.readline())
            self.assertEqual(len(row["messages"]), 4)
            self.assertIn("tools", row)
            self.assertEqual(len(row["tools"]), len(mcp_server.TOOLS))
            assistant_msg = row["messages"][2]
            self.assertEqual(assistant_msg["content"], "")
            self.assertEqual(assistant_msg["tool_calls"][0]["function"]["name"], "write_file")
            self.assertEqual(assistant_msg["tool_calls"][0]["function"]["arguments"], {"path": "Main.kt"})

    def test_modelfile_parity(self):
        modelfile_path = os.path.join(HARNESS_DIR, "Modelfile.custom")
        self.assertTrue(os.path.isfile(modelfile_path))
        with open(modelfile_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertTrue(content.startswith("FROM "))
        self.assertEqual(content.split("\n", 1)[1], rlvr_mlx.render_modelfile().split("\n", 1)[1])
        for marker in (
            "<|im_start|>system",
            "<tools>",
            "<tool_call>",
            "<tool_response>",
            "<|im_end|>",
            "SYSTEM You are Qwen, created by Alibaba Cloud. You are a helpful assistant.",
            'PARAMETER stop "<|im_end|>"',
        ):
            self.assertIn(marker, content)

    def test_generate_tasks_deterministic_and_loadable(self):
        tasks_a = generate_tasks.generate_tasks(count=120, seed=42)
        tasks_b = generate_tasks.generate_tasks(count=120, seed=42)
        self.assertEqual(tasks_a, tasks_b)
        self.assertEqual(len(tasks_a), 120)
        self.assertEqual(len({t["id"] for t in tasks_a}), 120)
        self.assertEqual(len({t["spec"] for t in tasks_a}), 120)
        self.assertEqual(
            {t["category"] for t in tasks_a},
            {"kotlin_concurrency", "ndk_cpp_cmake", "owasp_masvs", "c_systems"},
        )
        with tempfile.TemporaryDirectory() as td:
            tasks_json = os.path.join(td, "tasks.json")
            with open(tasks_json, "w", encoding="utf-8") as f:
                json.dump(tasks_a, f)
            loaded = eval_harness.load_eval_tasks(tasks_json)
            self.assertEqual(len(loaded), 120)

    def test_generated_workspace_tasks_fail_baseline_compile_and_test(self):
        tasks = generate_tasks.generate_tasks(count=16, seed=42)
        by_cat = {}
        for t in tasks:
            if t.get("workspace_files") and t["category"] not in by_cat:
                by_cat[t["category"]] = t
        self.assertEqual(set(by_cat.keys()), {"kotlin_concurrency", "ndk_cpp_cmake", "owasp_masvs"})

        for cat, task in by_cat.items():
            with tempfile.TemporaryDirectory() as td:
                eval_harness.materialize_workspace(td, task["workspace_files"])
                cmd, timeout = mcp_server.build_test_command(td, sandbox="host")
                res = subprocess.run(cmd, cwd=td, capture_output=True, text=True, timeout=timeout)
                self.assertNotEqual(res.returncode, 0, f"Baseline for {cat} ({task['id']}) unexpectedly passed!")

    def test_harvest_rlvr_helpers(self):
        with tempfile.TemporaryDirectory() as td:
            traj = os.path.join(td, "trajectories.jsonl")
            with open(traj, "w", encoding="utf-8") as f:
                f.write(json.dumps({"spec": "old_spec", "git_diff": "No changes.", "messages": []}) + "\n")
                f.write(json.dumps({"spec": "good_spec", "git_diff": "diff --git a/x b/x", "messages": []}) + "\n")

            self.assertEqual(harvest_rlvr.load_existing_specs(traj), {"good_spec"})
            kept, removed = harvest_rlvr.purge_legacy_trajectories(traj)
            self.assertEqual((kept, removed), (1, 1))
            self.assertTrue(os.path.isfile(traj + ".bak"))
            self.assertEqual(harvest_rlvr.load_existing_specs(traj), {"good_spec"})

    def test_parallel_read_mutate_guard_and_critic_diff_junit_validation(self):
        # 1. Mixed read + edit/write/compile_and_test batch must block mutations
        self.assertTrue(orchestrator.is_blocked_mixed_tool({"find_files", "edit_file"}, "edit_file"))
        self.assertFalse(orchestrator.is_blocked_mixed_tool({"find_files", "edit_file"}, "find_files"))
        self.assertFalse(orchestrator.is_blocked_mixed_tool({"write_file", "compile_and_test"}, "compile_and_test"))

        # 2. Submodule-only diff (Row 0 poison pattern) must be rejected by Critic precheck
        submodule_diff = (
            "diff --git a/app/src/main/cpp/third_party/llama.cpp b/app/src/main/cpp/third_party/llama.cpp\n"
            "deleted file mode 160000\nindex 94f3af3..0000000\n--- a/app/src/main/cpp/third_party/llama.cpp\n"
            "+++ /dev/null\n@@ -1 +0,0 @@\n-Subproject commit 94f3af3d09e74a0fb35f703194318d3b4037714a\n"
        )
        err = orchestrator.validate_critic_artifacts("Add `note_count` to `ToolBus.kt`", submodule_diff, "EXIT_CODE: 0\n")
        self.assertIsNotNone(err)
        self.assertIn("no source/build file code changes", err)

        # 3. Diff touching wrong file vs SPEC must be rejected
        wrong_file_diff = (
            "diff --git a/Other.kt b/Other.kt\n--- a/Other.kt\n+++ b/Other.kt\n@@ -1 +1 @@\n-a\n+b\n"
        )
        err2 = orchestrator.validate_critic_artifacts("Fix `ToolBus.kt`", wrong_file_diff, "EXIT_CODE: 0\n")
        self.assertIsNotNone(err2)
        self.assertIn("does not include any target file", err2)

        # 4. Gradle JUnit XML check catches added @Test that did not execute
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "gradlew"), "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\n")
            xml_dir = os.path.join(td, "app", "build", "test-results", "testDebugUnitTest")
            os.makedirs(xml_dir, exist_ok=True)
            with open(os.path.join(xml_dir, "TEST-AgentLoopTest.xml"), "w", encoding="utf-8") as f:
                f.write('<testsuite tests="1" failures="0" errors="0"><testcase name="existingTest"/></testsuite>')

            good_diff_missing_run = (
                "diff --git a/app/src/main/java/ToolBus.kt b/app/src/main/java/ToolBus.kt\n"
                "--- a/app/src/main/java/ToolBus.kt\n+++ b/app/src/main/java/ToolBus.kt\n@@ -1 +1 @@\n-a\n+b\n"
                "diff --git a/app/src/test/java/AgentLoopTest.kt b/app/src/test/java/AgentLoopTest.kt\n"
                "--- a/app/src/test/java/AgentLoopTest.kt\n+++ b/app/src/test/java/AgentLoopTest.kt\n@@ -1,2 +1,5 @@\n"
                "+    @Test\n+    fun toolBusNoteCountReturnsFileCount() {}\n"
            )
            err3 = orchestrator.validate_critic_artifacts(
                "Add `note_count` to `ToolBus.kt`",
                good_diff_missing_run,
                "EXIT_CODE: 0\n",
                workspace=td,
            )
            self.assertIsNotNone(err3)
            self.assertIn("toolBusNoteCountReturnsFileCount", err3)

            with open(os.path.join(xml_dir, "TEST-AgentLoopTest.xml"), "w", encoding="utf-8") as f:
                f.write(
                    '<testsuite tests="2" failures="0" errors="0">'
                    '<testcase name="existingTest"/>'
                    '<testcase name="toolBusNoteCountReturnsFileCount"/>'
                    "</testsuite>"
                )
            self.assertIsNone(
                orchestrator.validate_critic_artifacts(
                    "Add `note_count` to `ToolBus.kt` and add `toolBusNoteCountReturnsFileCount`",
                    good_diff_missing_run,
                    "EXIT_CODE: 0\n",
                    workspace=td,
                )
            )
            # Spec-named test absent from XML must be rejected even if diff only touched ToolBus.kt
            diff_without_test = (
                "diff --git a/app/src/main/java/ToolBus.kt b/app/src/main/java/ToolBus.kt\n"
                "--- a/app/src/main/java/ToolBus.kt\n+++ b/app/src/main/java/ToolBus.kt\n@@ -1 +1 @@\n-a\n+b\n"
            )
            err4 = orchestrator.validate_critic_artifacts(
                "Add `note_count` to `ToolBus.kt` and verify `missingSpecTestName` passes",
                diff_without_test,
                "EXIT_CODE: 0\n",
                workspace=td,
            )
            self.assertIsNotNone(err4)
            self.assertIn("missingSpecTestName", err4)

    def test_audit_packet_generation_and_sanity_flags(self):
        with tempfile.TemporaryDirectory() as td:
            traj = os.path.join(td, "trajectories.jsonl")
            out_md = os.path.join(td, "AUDIT_PACKET.md")
            records = [
                {
                    "model": "qwen2.5-coder:7b",
                    "spec": "Create `Main.kt`",
                    "turns": 1,
                    "critic_rejections": 0,
                    "critic_verdict": "APPROVED: ok",
                    "git_diff": "diff --git a/sub b/sub\n-Subproject commit abc\n",
                    "messages": [],
                },
                {
                    "model": "qwen3:14b",
                    "spec": "Fix `CMakeLists.txt` and `crypto_buf.cpp`",
                    "turns": 6,
                    "critic_rejections": 0,
                    "critic_verdict": "APPROVED: clean C++17 fix",
                    "git_diff": "diff --git a/CMakeLists.txt b/CMakeLists.txt\n@@ -1 +1 @@\n-set(CMAKE_CXX_STANDARD 14)\n+set(CMAKE_CXX_STANDARD 17)\n",
                    "messages": [
                        {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [{"function": {"name": "read_file", "arguments": {"path": "CMakeLists.txt"}}}],
                        },
                        {"role": "tool", "content": "   1: set(CMAKE_CXX_STANDARD 14)"},
                    ],
                },
                {
                    "model": "qwen2.5-coder:7b",
                    "spec": "Create `ring.c`",
                    "turns": 2,
                    "critic_rejections": 0,
                    "critic_verdict": "APPROVED: ok",
                    "git_diff": "diff --git a/ring.c b/ring.c\n@@ -0,0 +1,2 @@\n+#include <stdio.h>\n+int main() { return 0; }\n",
                    "messages": [],
                },
            ]
            with open(traj, "w", encoding="utf-8") as f:
                for r in records:
                    f.write(json.dumps(r) + "\n")

            report = audit_packet.generate_audit_packet(traj, out_md, seed=42)
            self.assertTrue(os.path.isfile(out_md))
            self.assertIn("Total Trajectories:** `3`", report)
            self.assertIn("submodule_only_diff", report)
            self.assertIn("suspicious_1_turn", report)
            self.assertIn("### Sample Row 1 — `qwen3:14b` (CPP)", report)

    def test_eval_harness_parsing_and_summary(self):
        sample_stdout = (
            "=== [Coder Turn 1 | qwen2.5-coder:7b] ===\n"
            "=== [Coder Turn 2 | qwen2.5-coder:7b] ===\n"
            "=== APPROVED BY CRITIC & VERIFIED EXIT 0 ===\n"
        )
        passed, turns = eval_harness.parse_orchestrator_output(sample_stdout)
        self.assertTrue(passed)
        self.assertEqual(turns, 2)

        summary = eval_harness.summarize_results(
            "qwen2.5-coder:7b",
            [
                {"id": "t1", "passed": True, "turns": 2, "elapsed_sec": 30.0},
                {"id": "t2", "passed": False, "turns": 8, "elapsed_sec": 90.0},
            ],
        )
        self.assertEqual(summary["passed"], 1)
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["pass_rate_pct"], 50.0)
        table = eval_harness.format_summary_table([summary])
        self.assertIn("1/2 (50.0%)", table)
        self.assertEqual(len(eval_harness.load_eval_tasks(None)), 6)

        with tempfile.TemporaryDirectory() as td:
            pass_test = os.path.join(td, "test_gate_ok.py")
            fail_test = os.path.join(td, "test_gate_fail.py")
            with open(pass_test, "w", encoding="utf-8") as f:
                f.write("import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n")
            with open(fail_test, "w", encoding="utf-8") as f:
                f.write("import unittest\nclass T(unittest.TestCase):\n    def test_fail(self): self.fail('boom')\n")
            ok, out_ok = eval_harness.run_security_gate(td, test_file="test_gate_ok.py")
            self.assertTrue(ok, out_ok)
            bad, out_bad = eval_harness.run_security_gate(td, test_file="test_gate_fail.py")
            self.assertFalse(bad)
            self.assertIn("boom", out_bad)

    def test_mcp_docker_sandbox_command_builder(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "main.c"), "w", encoding="utf-8") as f:
                f.write("int main(void) { return 0; }\n")
            cmd, timeout = mcp_server.build_test_command(td, sandbox="docker")
            self.assertEqual(cmd[:4], ["docker", "run", "--rm", "--network=none"])
            for flag in (
                "10001:10001",
                "--read-only",
                "/tmp:rw,noexec,nosuid,size=256m",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--pids-limit=256",
                "--memory=1g",
                f"{td}:/workspace:rw",
                "gcc:14",
            ):
                self.assertIn(flag, cmd)
            self.assertEqual(timeout, 30)

    def test_mcp_cmake_ctest_execution(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "CMakeLists.txt"), "w", encoding="utf-8") as f:
                f.write(
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(smoke LANGUAGES CXX)\n"
                    "set(CMAKE_CXX_STANDARD 17)\n"
                    "enable_testing()\n"
                    "add_executable(smoke_test main.cpp)\n"
                    "add_test(NAME smoke COMMAND smoke_test)\n"
                )
            with open(os.path.join(td, "main.cpp"), "w", encoding="utf-8") as f:
                f.write("#include <cassert>\nint main() { assert(1 + 1 == 2); return 0; }\n")
            mcp = orchestrator.MCPClient(MCP_SERVER, workspace=td)
            try:
                out = mcp.call_tool("compile_and_test", {})
                self.assertIn("EXIT_CODE: 0", out)
            finally:
                mcp.close()

    def test_recovery_snapshot_generation(self):
        with tempfile.TemporaryDirectory() as root:
            harness = os.path.join(root, "unix-mcp-agent-harness")
            android = os.path.join(root, "android-ndk-agent")
            os.makedirs(harness, exist_ok=True)
            os.makedirs(android, exist_ok=True)
            subprocess.run(
                "git init -q && git config user.email 't@local' && git config user.name 'T' && git commit --allow-empty -m 'harness init' -q",
                shell=True,
                cwd=harness,
                check=True,
            )
            with open(os.path.join(harness, "trajectories.jsonl"), "w", encoding="utf-8") as f:
                f.write(json.dumps({"model": "qwen2.5-coder:7b", "turns": 4, "git_diff": "diff --git a/a b/a"}) + "\n")
                f.write(json.dumps({"model": "qwen3:14b", "turns": 6, "git_diff": "No changes."}) + "\n")
            with open(os.path.join(harness, "eval_results.json"), "w", encoding="utf-8") as f:
                json.dump([{"model": "custom-qwen", "passed": 2, "total": 6, "pass_rate_pct": 33.3}], f)
            with open(os.path.join(root, "COMMERCIAL_ROADMAP.md"), "w", encoding="utf-8") as f:
                f.write(
                    "### Phase 4A: Demo (**COMPLETE**)\n- [x] **Demo:** Done\n\n"
                    "### Phase 4B: Pilot Outreach (**ACTIVE**)\n- [ ] **Outreach:** Launch\n"
                )
            handoff_path = os.path.join(root, "SESSION_HANDOFF.md")
            with open(handoff_path, "w", encoding="utf-8") as f:
                f.write("# SESSION HANDOFF\n\n## 1. Completed\n- Phase 4A\n\n---\n\n## 5. Fail-Safe Agent-to-Agent-to-Human Recovery Protocol\nstale\n")

            snap = recovery_snapshot.collect_snapshot(root)
            self.assertEqual(snap["trajectories"]["total"], 2)
            self.assertEqual(snap["trajectories"]["valid_diff"], 1)
            self.assertEqual(snap["roadmap"]["active_phase"], "Phase 4B: Pilot Outreach")
            updated = recovery_snapshot.update_session_handoff(handoff_path, snap)
            self.assertIn("## 1. Completed", updated)
            self.assertNotIn("\nstale\n", updated)
            self.assertIn("custom-qwen 2/6 (33.3%)", updated)
            self.assertIn("ROLE: External Auditor", updated)

    def test_maintenance_check_helpers(self):
        parsed = maintenance_check.parse_unittest_summary(
            "test_a ... ok\n\n----------------------------------------------------------------------\nRan 31 tests in 9.618s\n\nOK\n",
            returncode=0,
        )
        self.assertTrue(parsed["ok"])
        self.assertEqual((parsed["passed"], parsed["total"]), (31, 31))

        failed = maintenance_check.parse_unittest_summary(
            "Ran 10 tests in 1.2s\n\nFAILED (failures=2, errors=1)\n",
            returncode=1,
        )
        self.assertFalse(failed["ok"])
        self.assertEqual((failed["passed"], failed["failures"], failed["errors"]), (7, 2, 1))

        with tempfile.TemporaryDirectory() as td:
            md_path = os.path.join(td, "SALES_KIT.md")
            pdf_path = os.path.join(td, "SALES_KIT.pdf")
            with open(md_path, "w", encoding="utf-8") as f:
                f.write("Hi [First Name] at [Company], watch **[Link to 2-Min Demo Video]** and **[GitHub Repo Link]**.\n")
            self.assertTrue(maintenance_check.needs_pdf_regen(md_path, pdf_path))
            with open(pdf_path, "wb") as f:
                f.write(b"%PDF-1.4\n")
            os.utime(md_path, (1000, 1000))
            os.utime(pdf_path, (2000, 2000))
            self.assertFalse(maintenance_check.needs_pdf_regen(md_path, pdf_path))
            os.utime(md_path, (3000, 3000))
            self.assertTrue(maintenance_check.needs_pdf_regen(md_path, pdf_path))

            placeholders = recovery_snapshot.find_sales_kit_placeholders(md_path)
            self.assertEqual(placeholders, ["[Link to 2-Min Demo Video]", "[GitHub Repo Link]"])
            items = recovery_snapshot.build_human_action_items(placeholders)
            self.assertTrue(any("Demo Video" in item for item in items))

            # Verify orphan-file and internal markdown-link checks catch missing references/links
            h_dir = os.path.join(td, "unix-mcp-agent-harness")
            a_dir = os.path.join(td, "android-ndk-agent")
            os.makedirs(h_dir, exist_ok=True)
            os.makedirs(a_dir, exist_ok=True)
            with open(os.path.join(h_dir, "README.md"), "w", encoding="utf-8") as f:
                f.write("Uses [mod.py](mod.py).\n")
            with open(os.path.join(h_dir, "mod.py"), "w", encoding="utf-8") as f:
                f.write("x = 1\n")
            with open(os.path.join(a_dir, "README.md"), "w", encoding="utf-8") as f:
                f.write("Android.\n")
            self.assertTrue(maintenance_check.check_orphaned_files(td)["ok"])
            link_ok = maintenance_check.verify_markdown_links(td, rel_docs=("unix-mcp-agent-harness/README.md",))
            self.assertTrue(link_ok["ok"])

            with open(os.path.join(h_dir, "orphan.py"), "w", encoding="utf-8") as f:
                f.write("y = 2\n")
            orphan_fail = maintenance_check.check_orphaned_files(td)
            self.assertFalse(orphan_fail["ok"])
            self.assertEqual(orphan_fail["orphans"], ["unix-mcp-agent-harness/orphan.py"])

            with open(os.path.join(h_dir, "README.md"), "w", encoding="utf-8") as f:
                f.write("Broken [missing](does_not_exist.md).\n")
            link_fail = maintenance_check.verify_markdown_links(td, rel_docs=("unix-mcp-agent-harness/README.md",))
            self.assertFalse(link_fail["ok"])
            self.assertEqual(len(link_fail["broken"]), 1)

    def test_polyglot_runners_git_diff_and_execution(self):
        # 1. Verify build_test_command() auto-detection across Cargo, Go, npm, Python, and Makefile
        cases = [
            ("Cargo.toml", "[package]\nname='demo'\nversion='0.1.0'\n", "cargo test", "rust:1.83", 120),
            ("go.mod", "module example.com/demo\ngo 1.23\n", "go test ./...", "golang:1.23", 90),
            ("package.json", '{"name": "demo", "scripts": {"test": "node -e \\"process.exit(0)\\""}}\n', "npm test", "node:22", 90),
            ("pyproject.toml", "[project]\nname='demo'\nversion='0.1.0'\n", "pytest", "python:3.12", 60),
            ("test_sample.py", "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n", "pytest", "python:3.12", 60),
            ("Makefile", "test:\n\t@echo MAKE_OK\n", "make test", "gcc:14", 60),
        ]
        for fname, content, expected_cmd, expected_img, expected_timeout in cases:
            with tempfile.TemporaryDirectory() as td:
                with open(os.path.join(td, fname), "w", encoding="utf-8") as f:
                    f.write(content)
                host_cmd, host_timeout = mcp_server.build_test_command(td, sandbox="host")
                docker_cmd, docker_timeout = mcp_server.build_test_command(td, sandbox="docker")
                self.assertEqual(host_timeout, expected_timeout)
                self.assertEqual(docker_timeout, expected_timeout)
                self.assertIn(expected_cmd, host_cmd[-1])
                self.assertIn(expected_img, docker_cmd)

        # 2. Verify live compile_and_test + git_diff across Python, Makefile, and (when installed) npm/go/cargo
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(
                "git init -q && git config user.email 't@local' && git config user.name 'T' && git commit --allow-empty -m 'init' -q",
                shell=True,
                cwd=td,
                check=True,
            )
            with open(os.path.join(td, "calc.py"), "w", encoding="utf-8") as f:
                f.write("def add(a, b):\n    return a + b\n")
            with open(os.path.join(td, "test_calc.py"), "w", encoding="utf-8") as f:
                f.write("import unittest\nfrom calc import add\nclass TestCalc(unittest.TestCase):\n    def test_add(self): self.assertEqual(add(2, 3), 5)\n")
            for extra_name, extra_body in (
                ("app.ts", "export const x: number = 1;\n"),
                ("main.go", "package main\nfunc main() {}\n"),
                ("lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"),
            ):
                with open(os.path.join(td, extra_name), "w", encoding="utf-8") as f:
                    f.write(extra_body)

            mcp = orchestrator.MCPClient(MCP_SERVER, workspace=td)
            try:
                out = mcp.call_tool("compile_and_test", {})
                self.assertIn("EXIT_CODE: 0", out)
                diff = mcp.call_tool("git_diff", {})
                for tracked in ("calc.py", "test_calc.py", "app.ts", "main.go", "lib.rs"):
                    self.assertIn(tracked, diff)
                self.assertIsNone(orchestrator.validate_critic_artifacts("Fix `calc.py`", diff, out))
            finally:
                mcp.close()

        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "Makefile"), "w", encoding="utf-8") as f:
                f.write("test:\n\t@echo MAKE_PASS\n")
            mcp = orchestrator.MCPClient(MCP_SERVER, workspace=td)
            try:
                out = mcp.call_tool("compile_and_test", {})
                self.assertIn("EXIT_CODE: 0", out)
                self.assertIn("MAKE_PASS", out)
            finally:
                mcp.close()

        if shutil.which("npm"):
            with tempfile.TemporaryDirectory() as td:
                with open(os.path.join(td, "package.json"), "w", encoding="utf-8") as f:
                    f.write('{"name": "smoke", "scripts": {"test": "node -e \\"const a=require(\'assert\'); a.strictEqual(2+2,4); console.log(\'NODE_OK\')\\""}}\n')
                mcp = orchestrator.MCPClient(MCP_SERVER, workspace=td)
                try:
                    out = mcp.call_tool("compile_and_test", {})
                    self.assertIn("EXIT_CODE: 0", out)
                    self.assertIn("NODE_OK", out)
                finally:
                    mcp.close()


if __name__ == "__main__":
    unittest.main()
