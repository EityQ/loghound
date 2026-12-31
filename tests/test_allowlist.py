import unittest
from datetime import datetime, timedelta

from loghound.allowlist import parse_allowlist
from loghound.correlate import analyze
from loghound.events import Event

BASE = datetime(2026, 12, 29, 2, 0, 0)
SCANNER = "198.51.100.23"
ATTACKER = "203.0.113.45"


def failures(ip, count=12):
    return [Event(BASE + timedelta(minutes=i), "auth_failure", ip=ip,
                  user="deploy",
                  detail={"method": "password", "invalid_user": False})
            for i in range(count)]


class TestAllowlistParsing(unittest.TestCase):
    def test_single_ip(self):
        allowlist = parse_allowlist(["203.0.113.10"])
        self.assertEqual(allowlist.entries, ["203.0.113.10/32"])
        self.assertIn("203.0.113.10", allowlist)
        self.assertNotIn("203.0.113.11", allowlist)

    def test_comma_separated_and_repeatable(self):
        allowlist = parse_allowlist(
            ["203.0.113.10, 198.51.100.0/24", "192.0.2.1"])
        self.assertEqual(len(allowlist), 3)
        self.assertIn("198.51.100.99", allowlist)
        self.assertIn("192.0.2.1", allowlist)

    def test_cidr_matching_boundaries(self):
        allowlist = parse_allowlist(["198.51.100.0/24"])
        self.assertEqual(allowlist.match("198.51.100.0"),
                         "198.51.100.0/24")
        self.assertEqual(allowlist.match("198.51.100.255"),
                         "198.51.100.0/24")
        self.assertIsNone(allowlist.match("198.51.101.1"))

    def test_host_bits_in_cidr_are_normalized(self):
        allowlist = parse_allowlist(["198.51.100.7/24"])
        self.assertEqual(allowlist.entries, ["198.51.100.0/24"])
        self.assertIn("198.51.100.200", allowlist)

    def test_ipv6_ip_and_cidr(self):
        allowlist = parse_allowlist(["2001:db8::/32", "2001:db9::1"])
        self.assertIn("2001:db8:1::5", allowlist)
        self.assertIn("2001:db9::1", allowlist)
        self.assertNotIn("2001:dba::1", allowlist)

    def test_ipv4_entry_never_matches_ipv6_and_vice_versa(self):
        self.assertNotIn("2001:db8::1",
                         parse_allowlist(["0.0.0.0/0"]))
        self.assertNotIn("203.0.113.10", parse_allowlist(["::/0"]))

    def test_duplicates_collapsed_order_preserved(self):
        allowlist = parse_allowlist(
            ["192.0.2.1,203.0.113.10", "192.0.2.1"])
        self.assertEqual(allowlist.entries,
                         ["192.0.2.1/32", "203.0.113.10/32"])

    def test_none_and_empty_list_mean_no_allowlist(self):
        self.assertFalse(parse_allowlist(None))
        self.assertFalse(parse_allowlist([]))
        self.assertEqual(parse_allowlist(None).entries, [])

    def test_invalid_entries_raise_value_error(self):
        for bad in (["not-an-ip"], ["203.0.113.999"],
                    ["198.51.100.0/33"], ["example.com"],
                    ["203.0.113.10,"], [""], ["  "]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                parse_allowlist(bad)

    def test_invalid_entry_message_names_the_entry(self):
        with self.assertRaises(ValueError) as ctx:
            parse_allowlist(["203.0.113.10,bogus"])
        self.assertIn("bogus", str(ctx.exception))
        self.assertIn("--allowlist", str(ctx.exception))

    def test_match_of_none_or_garbage_ip_is_none(self):
        allowlist = parse_allowlist(["0.0.0.0/0"])
        self.assertIsNone(allowlist.match(None))
        self.assertIsNone(allowlist.match("not-an-ip"))


class TestAllowlistSuppression(unittest.TestCase):
    def test_allowlisted_actor_suppressed_by_default(self):
        events = failures(SCANNER) + failures(ATTACKER)
        actors, summary = analyze(
            events, [], allowlist=parse_allowlist(["198.51.100.0/24"]))
        self.assertEqual([a.ip for a in actors], [ATTACKER])
        self.assertEqual(summary["allowlisted_suppressed"], 1)
        self.assertEqual(summary["allowlist"], ["198.51.100.0/24"])
        self.assertEqual(summary["actors_seen"], 2)

    def test_show_allowlisted_includes_marked_actor(self):
        events = failures(SCANNER) + failures(ATTACKER)
        actors, summary = analyze(
            events, [], allowlist=parse_allowlist([SCANNER]),
            show_allowlisted=True)
        self.assertEqual({a.ip for a in actors}, {SCANNER, ATTACKER})
        scanner = [a for a in actors if a.ip == SCANNER][0]
        self.assertTrue(scanner.allowlisted)
        self.assertEqual(scanner.allowlist_match, SCANNER + "/32")
        self.assertEqual(summary["allowlisted_suppressed"], 0)

    def test_suppressed_actor_excluded_from_highest_severity(self):
        actors, summary = analyze(
            failures(SCANNER), [],
            allowlist=parse_allowlist(["198.51.100.0/24"]))
        self.assertEqual(actors, [])
        self.assertEqual(summary["highest_severity"], "info")
        self.assertEqual(summary["allowlisted_suppressed"], 1)

    def test_unattributed_local_activity_never_suppressed(self):
        events = [Event(BASE, "user_created",
                        detail={"new_user": "backup"})]
        actors, summary = analyze(
            events, [], allowlist=parse_allowlist(["0.0.0.0/0", "::/0"]))
        self.assertEqual([a.label for a in actors],
                         ["unattributed local activity"])
        self.assertEqual(summary["allowlisted_suppressed"], 0)

    def test_no_allowlist_behaves_as_before(self):
        actors, summary = analyze(failures(SCANNER), [])
        self.assertEqual([a.ip for a in actors], [SCANNER])
        self.assertFalse(actors[0].allowlisted)
        self.assertEqual(summary["allowlist"], [])
        self.assertEqual(summary["allowlisted_suppressed"], 0)


if __name__ == "__main__":
    unittest.main()
