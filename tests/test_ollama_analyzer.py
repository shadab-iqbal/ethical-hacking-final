"""Unit tests for enumtool/ollama_analyzer.py.

A FakeSession stands in for requests.Session, so no Ollama server, model or
network is needed. Warnings are printed to stderr, so most tests capture it.
"""
import contextlib
import io
import re
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import requests

from enumtool.config import ScanConfig
from enumtool.models import CommandRecord, HostResult, OSType, Service, WindowsInfo
from enumtool.ollama_analyzer import (CHECK_TIMEOUT, SEED, OllamaAnalyzer,
                                      utc_now)

BASE = "http://localhost:11434"
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$")


def make_config(**overrides):
    values = dict(start_time_utc=datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc),
                  output_path=Path("report.md"))
    values.update(overrides)
    return ScanConfig(**values)


class FakeResponse:
    def __init__(self, data=None, status=200, bad_json=False):
        self.data, self.status, self.bad_json = data, status, bad_json

    def raise_for_status(self):
        if self.status >= 400:
            raise requests.exceptions.HTTPError(f"{self.status} Server Error")

    def json(self):
        if self.bad_json:
            raise ValueError("response is not JSON")
        return self.data


def tags(*names):
    """What GET /api/tags returns for the given installed model names."""
    return FakeResponse({"models": [{"name": n} for n in names]})


def generated(text="This host looks like a domain controller."):
    """What POST /api/generate returns."""
    return FakeResponse({"response": text})


class FakeSession:
    """Replaces requests.Session. A response (or an Exception to raise) is
    returned for every GET; POST answers are consumed in order, last one repeats."""

    def __init__(self, get_result=None, post_results=None):
        self.get_result = get_result if get_result is not None else tags("gemma4:e4b")
        self.post_results = list(post_results) if post_results else [generated()]
        self.gets = []       # (url, timeout)
        self.posts = []      # (url, json, timeout)

    @staticmethod
    def _deliver(item):
        if isinstance(item, Exception):
            raise item
        return item

    def get(self, url, timeout=None):
        self.gets.append((url, timeout))
        return self._deliver(self.get_result)

    def post(self, url, json=None, timeout=None):
        self.posts.append((url, json, timeout))
        item = self.post_results.pop(0) if len(self.post_results) > 1 else self.post_results[0]
        return self._deliver(item)


def capture(function, *args):
    """Run function, returning (result, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = function(*args)
    return result, out.getvalue(), err.getvalue()


def make_host(ip="192.168.1.10"):
    host = HostResult(ip=ip, hostname="dc01.corp.local", domain="corp.local",
                      os_type=OSType.WINDOWS)
    host.add_service(Service(445, "tcp", "microsoft-ds"))
    host.add_service(Service(80, "tcp", "http", "Microsoft IIS httpd 10.0"))
    host.add_note("SMB signing is not required")
    host.add_note("Kerberos is open: probably a domain controller")
    host.windows = WindowsInfo(netbios_name="DC01", smb_signing="not required")
    return host


class CheckAvailableTests(unittest.TestCase):
    def check(self, session, **config):
        analyzer = OllamaAnalyzer(make_config(**config), session)
        result, out, err = capture(analyzer.check_available)
        return analyzer, result, out, err

    def test_available_when_the_model_is_installed(self):
        analyzer, result, _out, err = self.check(FakeSession(get_result=tags("gemma4:e4b")))
        self.assertTrue(result)
        self.assertEqual(analyzer.unavailable_reason, "")
        self.assertEqual(err, "")                       # nothing is printed on success

    def test_bare_model_name_matches_the_latest_tag(self):
        _a, result, _o, _e = self.check(FakeSession(get_result=tags("llama3.2:latest")),
                                        ai_model="llama3.2")
        self.assertTrue(result)

    def test_tagged_model_must_match_exactly(self):
        analyzer, result, _o, err = self.check(
            FakeSession(get_result=tags("gemma4:e2b", "llama3.2:latest")))
        self.assertFalse(result)
        reason = analyzer.unavailable_reason
        self.assertIn("model 'gemma4:e4b' is not installed", reason)
        self.assertIn("ollama pull gemma4:e4b", reason)
        self.assertIn("gemma4:e2b, llama3.2:latest", reason)
        self.assertIn("warning:", err)

    def test_no_models_installed(self):
        analyzer, result, _o, _e = self.check(FakeSession(get_result=tags()))
        self.assertFalse(result)
        self.assertIn("installed: none", analyzer.unavailable_reason)

    def test_server_not_running(self):
        session = FakeSession(get_result=requests.exceptions.ConnectionError("refused"))
        analyzer, result, _o, err = self.check(session)
        self.assertFalse(result)
        self.assertIn(f"Ollama is not reachable at {BASE}", analyzer.unavailable_reason)
        self.assertIn("ollama serve", analyzer.unavailable_reason)
        self.assertIn("The scan continues without it", err)

    def test_server_too_slow(self):
        session = FakeSession(get_result=requests.exceptions.ReadTimeout("slow"))
        analyzer, result, _o, _e = self.check(session)
        self.assertFalse(result)
        self.assertIn(f"did not respond within {CHECK_TIMEOUT} seconds",
                      analyzer.unavailable_reason)

    def test_http_error(self):
        analyzer, result, _o, _e = self.check(FakeSession(get_result=FakeResponse(status=500)))
        self.assertFalse(result)
        self.assertIn("Ollama API error", analyzer.unavailable_reason)

    def test_response_that_is_not_json(self):
        analyzer, result, _o, _e = self.check(FakeSession(get_result=FakeResponse(bad_json=True)))
        self.assertFalse(result)
        self.assertIn("Ollama API error", analyzer.unavailable_reason)

    def test_unexpected_json_shape_does_not_raise(self):
        # The module promises it "never raises": a JSON list is not what /api/tags returns
        analyzer, result, _o, _e = self.check(FakeSession(get_result=FakeResponse(["x"])))
        self.assertFalse(result)
        self.assertIn("Ollama API error", analyzer.unavailable_reason)

    def test_uses_the_configured_url_and_the_check_timeout(self):
        session = FakeSession()
        self.check(session, ollama_url="http://gpu-box:11434/")     # trailing slash
        self.assertEqual(session.gets, [("http://gpu-box:11434/api/tags", CHECK_TIMEOUT)])


class BuildPromptTests(unittest.TestCase):
    def test_contains_the_host_data(self):
        prompt = OllamaAnalyzer.build_prompt(make_host())
        for text in ("IP address: 192.168.1.10", "Hostname: dc01.corp.local",
                     "Operating system: Windows", "Domain: corp.local",
                     "- 80/tcp http (Microsoft IIS httpd 10.0)", "- 445/tcp microsoft-ds",
                     "- NetBIOS Name: DC01", "- SMB Signing: not required",
                     "- SMB signing is not required",
                     "- Kerberos is open: probably a domain controller"):
            self.assertIn(text, prompt)

    def test_asks_for_the_required_analysis(self):
        prompt = OllamaAnalyzer.build_prompt(make_host())
        self.assertIn("penetration tester", prompt)
        for heading in ("#### Host Role", "#### High-Risk Services",
                        "#### Recommended Follow-Up", "#### Relevant CVEs"):
            self.assertIn(heading, prompt)

    def test_is_deterministic(self):
        self.assertEqual(OllamaAnalyzer.build_prompt(make_host()),
                         OllamaAnalyzer.build_prompt(make_host()))

    def test_does_not_depend_on_the_order_the_data_was_added(self):
        first = make_host()
        second = HostResult(ip=first.ip, hostname=first.hostname, domain=first.domain,
                            os_type=first.os_type)
        for service in reversed(first.services):
            second.add_service(service)
        for note in reversed(first.unverified_notes):
            second.add_note(note)
        second.windows = WindowsInfo(smb_signing="not required", netbios_name="DC01")
        self.assertEqual(OllamaAnalyzer.build_prompt(first), OllamaAnalyzer.build_prompt(second))

    def test_services_are_sorted_by_protocol_and_port(self):
        prompt = OllamaAnalyzer.build_prompt(make_host())
        self.assertLess(prompt.index("80/tcp"), prompt.index("445/tcp"))

    def test_never_includes_raw_command_output(self):
        host = make_host()
        host.add_command(CommandRecord("nmap -sV 192.168.1.10",
                                       "RAW-OUTPUT-MARKER\nsecond raw line"))
        prompt = OllamaAnalyzer.build_prompt(host)
        self.assertNotIn("RAW-OUTPUT-MARKER", prompt)
        self.assertNotIn("nmap -sV", prompt)

    def test_missing_data_gets_placeholders(self):
        prompt = OllamaAnalyzer.build_prompt(HostResult(ip="10.0.0.5"))
        self.assertIn("Hostname: unknown", prompt)
        self.assertIn("Operating system: Unknown", prompt)
        self.assertIn("Domain: none detected", prompt)
        self.assertIn("Open services:\n- none", prompt)
        self.assertIn("Windows details:\n- none", prompt)
        self.assertIn("Unverified / probable information:\n- none", prompt)

    def test_curly_braces_in_scan_data_do_not_break_the_template(self):
        host = HostResult(ip="10.0.0.5", hostname="{weird}")
        host.add_note("banner said {0} and {name}")
        prompt = OllamaAnalyzer.build_prompt(host)
        self.assertIn("Hostname: {weird}", prompt)
        self.assertIn("banner said {0} and {name}", prompt)

    def test_prompt_hash(self):
        digest = OllamaAnalyzer.prompt_hash("abc")
        self.assertRegex(digest, r"^[0-9a-f]{12}$")
        self.assertEqual(digest, OllamaAnalyzer.prompt_hash("abc"))
        self.assertNotEqual(digest, OllamaAnalyzer.prompt_hash("abd"))


class AnalyzeTests(unittest.TestCase):
    def analyze(self, session, host=None, **config):
        analyzer = OllamaAnalyzer(make_config(**config), session)
        result, _out, err = capture(analyzer.analyze, host or make_host())
        return result, err

    def test_successful_analysis(self):
        session = FakeSession(post_results=[generated("  Domain controller.\n\n- SMB relay  \n")])
        with mock.patch("enumtool.ollama_analyzer.utc_now", return_value="2026-11-30 03:42 UTC"):
            result, err = self.analyze(session)
        self.assertEqual(result.model, "gemma4:e4b")
        self.assertEqual(result.analyzed_utc, "2026-11-30 03:42 UTC")
        self.assertEqual(result.text, "Domain controller.\n\n- SMB relay")   # stripped
        self.assertEqual(result.skipped_reason, "")
        self.assertEqual(err, "")

    def test_request_sent_to_ollama(self):
        host = make_host()
        session = FakeSession()
        self.analyze(session, host, ai_timeout=45)
        url, payload, timeout = session.posts[0]
        self.assertEqual(url, f"{BASE}/api/generate")
        self.assertEqual(timeout, 45)                       # --ai-timeout is honoured
        self.assertEqual(payload["model"], "gemma4:e4b")
        self.assertIs(payload["stream"], False)
        self.assertEqual(payload["options"], {"temperature": 0, "seed": SEED})
        self.assertEqual(payload["prompt"], OllamaAnalyzer.build_prompt(host))

    def test_ai_model_flag_routes_the_request_and_labels_the_result(self):
        session = FakeSession(get_result=tags("gemma4:e2b"))
        result, _err = self.analyze(session, ai_model="gemma4:e2b")
        self.assertEqual(session.posts[0][1]["model"], "gemma4:e2b")
        self.assertEqual(result.model, "gemma4:e2b")
        self.assertTrue(result.text)

    def test_timestamp_format(self):
        self.assertRegex(utc_now(), TIMESTAMP_RE)
        result, _err = self.analyze(FakeSession())
        self.assertRegex(result.analyzed_utc, TIMESTAMP_RE)

    def test_model_check_runs_once_for_many_hosts(self):
        session = FakeSession()
        analyzer = OllamaAnalyzer(make_config(), session)
        capture(analyzer.analyze, make_host("10.0.0.1"))
        capture(analyzer.analyze, make_host("10.0.0.2"))
        self.assertEqual(len(session.gets), 1)
        self.assertEqual(len(session.posts), 2)

    def test_unavailable_ollama_skips_without_posting(self):
        session = FakeSession(get_result=requests.exceptions.ConnectionError("refused"))
        result, err = self.analyze(session)
        self.assertEqual(session.posts, [])
        self.assertEqual(result.text, "")
        self.assertEqual(result.analyzed_utc, "")
        self.assertEqual(result.model, "gemma4:e4b")
        self.assertTrue(result.skipped_reason.startswith("AI analysis was skipped:"))
        self.assertIn("not reachable", result.skipped_reason)
        self.assertIn("warning:", err)

    def test_timeout_mentions_the_flag_to_fix_it(self):
        session = FakeSession(post_results=[requests.exceptions.ReadTimeout("slow")])
        result, err = self.analyze(session, ai_timeout=30)
        self.assertEqual(result.text, "")
        self.assertIn("did not answer within 30 seconds", result.skipped_reason)
        self.assertIn("--ai-timeout", result.skipped_reason)
        self.assertIn("192.168.1.10", err)                  # the warning names the host

    def test_connection_lost_during_generation(self):
        session = FakeSession(post_results=[requests.exceptions.ConnectionError("reset")])
        result, _err = self.analyze(session)
        self.assertIn("the connection to Ollama was lost", result.skipped_reason)

    def test_http_error_from_generate(self):
        session = FakeSession(post_results=[FakeResponse(status=500)])
        result, _err = self.analyze(session)
        self.assertTrue(result.skipped_reason.startswith("AI analysis failed:"))
        self.assertIn("Ollama API error", result.skipped_reason)

    def test_generate_response_that_is_not_json(self):
        session = FakeSession(post_results=[FakeResponse(bad_json=True)])
        result, _err = self.analyze(session)
        self.assertIn("Ollama API error", result.skipped_reason)

    def test_unexpected_json_shape_from_generate_does_not_raise(self):
        session = FakeSession(post_results=[FakeResponse(["not", "a", "dict"])])
        result, _err = self.analyze(session)
        self.assertEqual(result.text, "")
        self.assertTrue(result.skipped_reason)

    def test_empty_responses_are_treated_as_failures(self):
        for body in ({"response": ""}, {"response": "   \n "}, {}):
            session = FakeSession(post_results=[FakeResponse(body)])
            result, _err = self.analyze(session)
            self.assertEqual(result.text, "", body)
            self.assertIn("empty response", result.skipped_reason)


class AnalyzeAllTests(unittest.TestCase):
    def run_all(self, session, hosts, **config):
        analyzer = OllamaAnalyzer(make_config(**config), session)
        _result, out, err = capture(analyzer.analyze_all, hosts)
        return out, err

    def test_every_host_gets_an_analysis(self):
        hosts = [make_host("10.0.0.1"), make_host("10.0.0.2")]
        session = FakeSession()
        out, err = self.run_all(session, hosts)
        for host in hosts:
            self.assertTrue(host.ai.text)
            self.assertEqual(host.ai.model, "gemma4:e4b")
        self.assertEqual(len(session.gets), 1)              # availability checked once
        self.assertEqual(len(session.posts), 2)
        self.assertIn("[1/2] asking gemma4:e4b about 10.0.0.1", out)
        self.assertIn("[2/2] asking gemma4:e4b about 10.0.0.2", out)
        self.assertEqual(err, "")

    def test_unavailable_ollama_marks_every_host_and_warns_once(self):
        hosts = [make_host("10.0.0.1"), make_host("10.0.0.2"), make_host("10.0.0.3")]
        session = FakeSession(get_result=requests.exceptions.ConnectionError("refused"))
        out, err = self.run_all(session, hosts)
        self.assertEqual(session.posts, [])
        self.assertEqual(err.count("warning:"), 1)
        self.assertNotIn("asking", out)
        for host in hosts:
            self.assertEqual(host.ai.text, "")
            self.assertIn("not reachable", host.ai.skipped_reason)

    def test_one_failing_host_does_not_stop_the_rest(self):
        hosts = [make_host("10.0.0.1"), make_host("10.0.0.2")]
        session = FakeSession(post_results=[requests.exceptions.ReadTimeout("slow"),
                                            generated("Second host analysis.")])
        self.run_all(session, hosts)
        self.assertIn("did not answer", hosts[0].ai.skipped_reason)
        self.assertEqual(hosts[1].ai.text, "Second host analysis.")

    def test_missing_model_is_reported_for_all_hosts(self):
        hosts = [make_host("10.0.0.1")]
        self.run_all(FakeSession(get_result=tags("llama3.2:latest")), hosts)
        self.assertIn("ollama pull gemma4:e4b", hosts[0].ai.skipped_reason)

    def test_empty_host_list_is_fine(self):
        self.run_all(FakeSession(), [])


if __name__ == "__main__":
    unittest.main()
