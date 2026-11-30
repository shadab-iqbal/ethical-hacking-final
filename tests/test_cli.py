import contextlib
import io
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from enumtool import cli


class FilenameTests(unittest.TestCase):
    def test_default_name_is_utc_even_for_other_timezones(self):
        est = timezone(timedelta(hours=-5))
        start = datetime(2026, 11, 28, 22, 7, tzinfo=est)     # 03:07 UTC next day
        self.assertEqual(cli.default_report_name(start),
                         "host_enumeration_report_20261129_0307_UTC.md")


class OutputPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.start = datetime(2026, 1, 2, 3, 4, tzinfo=timezone.utc)

    def test_default_goes_to_current_directory(self):
        old = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, old)
        path = cli.resolve_output_path(None, self.start)
        self.assertEqual(path.parent, Path(self.tmp.name).resolve())

    def test_custom_file_and_directory(self):
        custom = Path(self.tmp.name) / "sub" / "scan.md"
        self.assertEqual(cli.resolve_output_path(str(custom), self.start), custom.resolve())
        self.assertTrue(custom.parent.is_dir())               # created
        as_dir = cli.resolve_output_path(self.tmp.name, self.start)
        self.assertEqual(as_dir.name, "host_enumeration_report_20260102_0304_UTC.md")


class MainTests(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out_file = str(Path(self.tmp.name) / "r.md")

    def test_help_mentions_required_options(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ctx:
            cli.build_parser().parse_args(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        for text in ("--no-ai", "--ai-model", "--exclude", "-o", "gemma4:e4b", "example"):
            self.assertIn(text, out.getvalue())

    def test_exclusion_applied(self):
        code, out, _ = self.run_main("192.168.1.0/30", "-e", "192.168.1.2",
                                     "-o", self.out_file, "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("192.168.1.1", out)
        self.assertNotIn("192.168.1.2\n", out)

    def test_ai_flags_flow_into_config(self):
        with mock.patch.object(cli, "run_pipeline", return_value=0) as pipe:
            self.run_main("10.0.0.1", "--ai-model", "gemma4:e2b", "--no-ai", "-o", self.out_file)
        config = pipe.call_args[0][0]
        self.assertEqual(config.ai_model, "gemma4:e2b")
        self.assertTrue(config.no_ai)

    def test_default_model(self):
        with mock.patch.object(cli, "run_pipeline", return_value=0) as pipe:
            self.run_main("10.0.0.1", "-o", self.out_file)
        self.assertEqual(pipe.call_args[0][0].ai_model, "gemma4:e4b")

    def test_invalid_target_exit_code_2(self):
        code, _, err = self.run_main("999.1.1.1", "-o", self.out_file)
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_dns_declined_aborts_before_resolving(self):
        with mock.patch.object(cli, "confirm_dns_servers", return_value=False):
            code, _, err = self.run_main("localhost", "-o", self.out_file)
        self.assertEqual(code, 1)
        self.assertIn("Aborted", err)

    def test_dns_confirmed_continues(self):
        with mock.patch.object(cli, "confirm_dns_servers", return_value=True):
            code, out, _ = self.run_main("localhost", "-o", self.out_file, "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("127.0.0.1", out)

    def test_bad_timeout(self):
        code, _, _ = self.run_main("10.0.0.1", "--ai-timeout", "0", "-o", self.out_file)
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
