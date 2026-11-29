import io
import ipaddress
import unittest

from enumtool.dns_safety import confirm_dns_servers
from enumtool.scope import MAX_TARGETS, ScopeError, ScopeResolver

FAKE_DNS = {"web.lab": ["192.168.1.20"], "db.lab": ["192.168.1.30", "192.168.1.31"]}


def fake_resolver(name):
    if name not in FAKE_DNS:
        raise ScopeError(f"Could not resolve '{name}'")
    return [ipaddress.IPv4Address(a) for a in FAKE_DNS[name]]


def run(targets, exclude=""):
    return ScopeResolver(targets, exclude, resolver=fake_resolver).resolve()


class ScopeTests(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual(run("10.0.0.5").hosts, ["10.0.0.5"])

    def test_cidr_skips_network_and_broadcast(self):
        self.assertEqual(run("192.168.1.0/30").hosts, ["192.168.1.1", "192.168.1.2"])

    def test_slash32_and_slash31(self):
        self.assertEqual(run("10.0.0.1/32").hosts, ["10.0.0.1"])
        self.assertEqual(len(run("10.0.0.0/31").hosts), 2)

    def test_mixed_list_dedupes_and_sorts(self):
        r = run("192.168.1.20, web.lab, 10.0.0.1,10.0.0.1")
        self.assertEqual(r.hosts, ["10.0.0.1", "192.168.1.20"])
        self.assertEqual(r.hostnames["192.168.1.20"], "web.lab")

    def test_exclude_ip_inside_cidr(self):
        r = run("192.168.1.0/29", "192.168.1.3")
        self.assertNotIn("192.168.1.3", r.hosts)
        self.assertEqual(r.excluded, ["192.168.1.3"])

    def test_exclude_subnet(self):
        r = run("192.168.1.0/28", "192.168.1.0/29")
        self.assertEqual(r.hosts[0], "192.168.1.8")

    def test_exclude_dns_name(self):
        r = run("192.168.1.30,192.168.1.31,192.168.1.40", "db.lab")
        self.assertEqual(r.hosts, ["192.168.1.40"])

    def test_everything_excluded_warns(self):
        r = run("10.0.0.5", "10.0.0.0/24")
        self.assertEqual(r.hosts, [])
        self.assertTrue(r.warnings)

    def test_unresolvable_target_is_skipped_with_warning(self):
        r = run("nope.lab,10.0.0.1")
        self.assertEqual(r.hosts, ["10.0.0.1"])
        self.assertTrue(r.warnings)

    def test_unresolvable_exclusion_is_fatal(self):
        with self.assertRaises(ScopeError):
            run("10.0.0.1", "nope.lab")

    def test_invalid_input(self):
        for bad in ("999.1.1.1", "10.0.0.0/33", "bad_host!", "", " , "):
            with self.assertRaises(ScopeError, msg=bad):
                run(bad)

    def test_too_large(self):
        with self.assertRaises(ScopeError):
            run("10.0.0.0/8")
        self.assertGreater(2 ** 24, MAX_TARGETS)

    def test_dns_names_property(self):
        res = ScopeResolver("web.lab,10.0.0.1", "db.lab", resolver=fake_resolver)
        self.assertEqual(res.dns_names, ["db.lab", "web.lab"])


class DnsPromptTests(unittest.TestCase):
    def ask(self, answer):
        def fake_input(_prompt):
            if isinstance(answer, Exception):
                raise answer
            return answer
        return confirm_dns_servers(["web.lab"], fake_input, io.StringIO())

    def test_default_is_no(self):
        self.assertFalse(self.ask(""))
        self.assertFalse(self.ask("n"))
        self.assertFalse(self.ask("maybe"))
        self.assertFalse(self.ask(EOFError()))

    def test_yes(self):
        self.assertTrue(self.ask("y"))
        self.assertTrue(self.ask(" YES "))


if __name__ == "__main__":
    unittest.main()
