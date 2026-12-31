import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from loghound import cli

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    stdin = io.StringIO(stdin_text) if stdin_text is not None else None
    patches = [redirect_stdout(out), redirect_stderr(err)]
    if stdin is not None:
        patches.append(mock.patch("sys.stdin", stdin))
    for patch in patches:
        patch.__enter__()
    try:
        code = cli.main(argv)
    finally:
        for patch in reversed(patches):
            patch.__exit__(None, None, None)
    return code, out.getvalue(), err.getvalue()


class TempLogMixin:
    def make_log(self, text):
        handle = tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name


class TestCliBasics(unittest.TestCase):
    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_help(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--help"])
        self.assertEqual(ctx.exception.code, 0)

    def test_analyze_help_has_examples(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit):
                cli.main(["--help"])
        self.assertIn("examples:", out.getvalue())

    def test_no_command_is_usage_error(self):
        code, out, _ = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("loghound", out)

    def test_no_inputs_is_usage_error(self):
        code, _, err = run_cli(["analyze"])
        self.assertEqual(code, 2)
        self.assertIn("--auth", err)

    def test_both_stdin_is_usage_error(self):
        code, _, err = run_cli(["analyze", "--auth", "-", "--web", "-"])
        self.assertEqual(code, 2)
        self.assertIn("stdin", err)

    def test_window_out_of_range_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["analyze", "--auth", "x.log", "--window-minutes",
                     "1"])
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_file_is_runtime_error_one_line(self):
        code, _, err = run_cli(["analyze", "--auth",
                                "/nonexistent/auth.log"])
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)
        self.assertNotIn("Traceback", err)


class TestAnalyzeCommand(TempLogMixin, unittest.TestCase):
    def test_example_logs_full_story(self):
        code, out, _ = run_cli([
            "analyze",
            "--auth", os.path.join(EXAMPLES, "auth.log"),
            "--web", os.path.join(EXAMPLES, "access.log"),
            "--year", "2026"])
        self.assertEqual(code, 0)
        self.assertIn("Actor 203.0.113.45 - severity critical "
                      "(score 100/100)", out)
        self.assertIn("Password spraying", out)
        self.assertIn("Brute force", out)
        self.assertIn("new account 'backup'", out)
        self.assertIn("Actor 192.0.2.10 - severity low", out)

    def test_example_logs_json(self):
        code, out, _ = run_cli([
            "analyze",
            "--auth", os.path.join(EXAMPLES, "auth.log"),
            "--web", os.path.join(EXAMPLES, "access.log"),
            "--year", "2026", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["highest_severity"], "critical")
        self.assertEqual(data["methodology"]
                         ["correlation_window_minutes"], 60)
        attacker = data["actors"][0]
        self.assertEqual(attacker["ip"], "203.0.113.45")
        self.assertEqual(attacker["score"], 100)
        types = {f["type"] for f in attacker["findings"]}
        self.assertIn("success_after_failures", types)
        self.assertIn("persistence_new_user", types)

    def test_min_severity_filter(self):
        code, out, _ = run_cli([
            "analyze",
            "--auth", os.path.join(EXAMPLES, "auth.log"),
            "--web", os.path.join(EXAMPLES, "access.log"),
            "--year", "2026", "--min-severity", "high"])
        self.assertEqual(code, 0)
        self.assertIn("203.0.113.45", out)
        self.assertNotIn("192.0.2.10", out)
        self.assertIn("reported: 1", out)

    def test_fail_on_critical_exits_1(self):
        code, _, _ = run_cli([
            "analyze",
            "--auth", os.path.join(EXAMPLES, "auth.log"),
            "--year", "2026", "--fail-on", "critical"])
        self.assertEqual(code, 1)

    def test_fail_on_above_findings_exits_0(self):
        path = self.make_log(
            "Dec 29 08:15:20 web01 sshd[1]: Accepted publickey for "
            "admin from 192.0.2.10 port 60122 ssh2\n")
        code, _, _ = run_cli(["analyze", "--auth", path, "--year",
                              "2026", "--fail-on", "high"])
        self.assertEqual(code, 0)

    def test_stdin_web_log(self):
        text = ('198.51.100.23 - - [29/Dec/2026:03:10:02 +0000] '
                '"GET /.env HTTP/1.1" 404 512 "-" "curl/8.0"\n' * 3)
        code, out, _ = run_cli(["analyze", "--web", "-"],
                               stdin_text=text)
        self.assertEqual(code, 0)
        self.assertIn("Sensitive-path probing", out)

    def test_bare_flags_mean_analyze(self):
        path = self.make_log(
            "Dec 29 08:15:20 web01 sshd[1]: Accepted publickey for "
            "admin from 192.0.2.10 port 60122 ssh2\n")
        code, out, _ = run_cli(["--auth", path, "--year", "2026"])
        self.assertEqual(code, 0)
        self.assertIn("192.0.2.10", out)

    def test_unrecognizable_input_is_runtime_error(self):
        path = self.make_log("this is not a log\nat all\n")
        code, _, err = run_cli(["analyze", "--auth", path])
        self.assertEqual(code, 1)
        self.assertIn("no recognizable log lines", err)
        self.assertNotIn("Traceback", err)


class TestAllowlistFlag(TempLogMixin, unittest.TestCase):
    def scanner_log(self):
        # 12 failures from the scanner address: brute-force finding.
        return self.make_log("".join(
            "Dec 29 02:%02d:00 web01 sshd[1]: Failed password for "
            "deploy from 198.51.100.23 port 22 ssh2\n" % minute
            for minute in range(12)))

    def test_allowlist_suppresses_actor_and_counts_it(self):
        code, out, _ = run_cli([
            "analyze", "--auth", self.scanner_log(), "--year", "2026",
            "--allowlist", "198.51.100.0/24"])
        self.assertEqual(code, 0)
        self.assertNotIn("Actor 198.51.100.23", out)
        self.assertIn("allowlist: 198.51.100.0/24 "
                      "(1 actor(s) suppressed", out)
        self.assertIn("reported: 0", out)

    def test_show_allowlisted_marks_actor(self):
        code, out, _ = run_cli([
            "analyze", "--auth", self.scanner_log(), "--year", "2026",
            "--allowlist", "198.51.100.23", "--show-allowlisted"])
        self.assertEqual(code, 0)
        self.assertIn("Actor 198.51.100.23", out)
        self.assertIn("[allowlisted: 198.51.100.23/32]", out)

    def test_allowlist_repeatable_and_json_summary(self):
        code, out, _ = run_cli([
            "analyze", "--auth", self.scanner_log(), "--year", "2026",
            "--allowlist", "192.0.2.1",
            "--allowlist", "198.51.100.0/24,203.0.113.10", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["actors"], [])
        self.assertEqual(data["summary"]["allowlisted_suppressed"], 1)
        self.assertEqual(data["summary"]["allowlist"],
                         ["192.0.2.1/32", "198.51.100.0/24",
                          "203.0.113.10/32"])

    def test_invalid_allowlist_is_usage_error(self):
        code, _, err = run_cli([
            "analyze", "--auth", self.scanner_log(), "--year", "2026",
            "--allowlist", "not-an-ip"])
        self.assertEqual(code, 2)
        self.assertIn("invalid --allowlist entry 'not-an-ip'", err)
        self.assertNotIn("Traceback", err)

    def test_suppressed_actor_does_not_trigger_fail_on(self):
        code, _, _ = run_cli([
            "analyze", "--auth", self.scanner_log(), "--year", "2026",
            "--allowlist", "198.51.100.0/24", "--fail-on", "medium"])
        self.assertEqual(code, 0)
        code, _, _ = run_cli([
            "analyze", "--auth", self.scanner_log(), "--year", "2026",
            "--allowlist", "198.51.100.0/24", "--show-allowlisted",
            "--fail-on", "medium"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
