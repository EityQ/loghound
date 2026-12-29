import unittest
from datetime import datetime

from loghound.parsers import (is_sensitive_path, parse_auth_line,
                              parse_auth_log, parse_web_line, parse_web_log)

YEAR = 2026


class TestAuthParser(unittest.TestCase):
    def test_failed_password(self):
        event = parse_auth_line(
            "Dec 29 02:14:01 web01 sshd[123]: Failed password for deploy "
            "from 203.0.113.45 port 41000 ssh2", year=YEAR)
        self.assertEqual(event.kind, "auth_failure")
        self.assertEqual(event.ip, "203.0.113.45")
        self.assertEqual(event.user, "deploy")
        self.assertEqual(event.detail["method"], "password")
        self.assertFalse(event.detail["invalid_user"])
        self.assertEqual(event.timestamp, datetime(2026, 12, 29, 2, 14, 1))

    def test_failed_invalid_user_flagged(self):
        event = parse_auth_line(
            "Dec 29 02:14:01 web01 sshd[123]: Failed password for "
            "invalid user admin from 203.0.113.45 port 41000 ssh2",
            year=YEAR)
        self.assertEqual(event.user, "admin")
        self.assertTrue(event.detail["invalid_user"])

    def test_accepted_publickey(self):
        event = parse_auth_line(
            "Dec 29 08:15:20 web01 sshd[1501]: Accepted publickey for "
            "admin from 192.0.2.10 port 60122 ssh2", year=YEAR)
        self.assertEqual(event.kind, "auth_success")
        self.assertEqual(event.detail["method"], "publickey")

    def test_invalid_user_line(self):
        event = parse_auth_line(
            "Dec 29 02:14:01 web01 sshd[123]: Invalid user oracle from "
            "203.0.113.45 port 41000", year=YEAR)
        self.assertEqual(event.kind, "invalid_user")
        self.assertEqual(event.user, "oracle")

    def test_ipv6_source(self):
        event = parse_auth_line(
            "Dec 29 02:14:01 web01 sshd[123]: Failed password for root "
            "from 2001:db8::1 port 41000 ssh2", year=YEAR)
        self.assertEqual(event.ip, "2001:db8::1")

    def test_hostname_source_rejected(self):
        event = parse_auth_line(
            "Dec 29 02:14:01 web01 sshd[123]: Failed password for root "
            "from attacker.example.com port 41000 ssh2", year=YEAR)
        self.assertIsNone(event)

    def test_sudo_command(self):
        event = parse_auth_line(
            "Dec 29 02:33:41 web01 sudo: deploy : TTY=pts/0 ; "
            "PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash", year=YEAR)
        self.assertEqual(event.kind, "sudo")
        self.assertEqual(event.user, "deploy")
        self.assertEqual(event.detail["target_user"], "root")
        self.assertEqual(event.detail["command"], "/bin/bash")
        self.assertIsNone(event.ip)

    def test_sudo_failure(self):
        event = parse_auth_line(
            "Dec 29 02:33:41 web01 sudo: deploy : 3 incorrect password "
            "attempts ; TTY=pts/0 ; USER=root ; COMMAND=/bin/bash",
            year=YEAR)
        self.assertEqual(event.kind, "sudo_failure")

    def test_useradd_new_user(self):
        event = parse_auth_line(
            "Dec 29 02:34:53 web01 useradd[1402]: new user: name=backup, "
            "UID=1002, GID=1002, home=/home/backup, shell=/bin/bash",
            year=YEAR)
        self.assertEqual(event.kind, "user_created")
        self.assertEqual(event.detail["new_user"], "backup")

    def test_adduser_new_user(self):
        event = parse_auth_line(
            "Dec 29 02:34:53 web01 adduser[1402]: Adding new user "
            "`backup' (1002) with group `backup' ...", year=YEAR)
        self.assertEqual(event.kind, "user_created")
        self.assertEqual(event.detail["new_user"], "backup")

    def test_authorized_keys_indicator_extracts_user(self):
        event = parse_auth_line(
            "Dec 29 02:36:10 web01 file-integrity[811]: modified "
            "/home/deploy/.ssh/authorized_keys (key added)", year=YEAR)
        self.assertEqual(event.kind, "authorized_keys")
        self.assertEqual(event.user, "deploy")

    def test_iso_timestamp_line(self):
        event = parse_auth_line(
            "2026-12-29T02:14:01+0000 web01 sshd[123]: Failed password "
            "for root from 203.0.113.45 port 41000 ssh2")
        self.assertEqual(event.kind, "auth_failure")
        self.assertEqual(event.timestamp, datetime(2026, 12, 29, 2, 14, 1))

    def test_iso_offset_converted_to_utc(self):
        event = parse_auth_line(
            "2026-12-29T04:14:01+02:00 web01 sshd[123]: Failed password "
            "for root from 203.0.113.45 port 41000 ssh2")
        self.assertEqual(event.timestamp, datetime(2026, 12, 29, 2, 14, 1))

    def test_unrecognized_line_is_none(self):
        self.assertIsNone(parse_auth_line(
            "Dec 29 06:25:01 web01 systemd[1]: Started Daily apt "
            "download activities.", year=YEAR))
        self.assertIsNone(parse_auth_line("not a log line", year=YEAR))

    def test_parse_log_counts_unparsed_and_skips_comments(self):
        events, unparsed = parse_auth_log([
            "# synthetic header",
            "",
            "Dec 29 02:14:01 web01 sshd[123]: Failed password for root "
            "from 203.0.113.45 port 41000 ssh2",
            "Dec 29 06:25:01 web01 systemd[1]: Started something.",
        ], year=YEAR)
        self.assertEqual(len(events), 1)
        self.assertEqual(unparsed, 1)


class TestWebParser(unittest.TestCase):
    def test_combined_format(self):
        event = parse_web_line(
            '203.0.113.45 - - [29/Dec/2026:02:03:53 +0000] '
            '"GET /.env HTTP/1.1" 404 512 "-" "curl/8.0"')
        self.assertEqual(event.kind, "web_request")
        self.assertEqual(event.ip, "203.0.113.45")
        self.assertEqual(event.detail["status"], 404)
        self.assertEqual(event.detail["path"], "/.env")
        self.assertTrue(event.detail["sensitive_path"])
        self.assertEqual(event.timestamp, datetime(2026, 12, 29, 2, 3, 53))

    def test_common_format_without_referer_agent(self):
        event = parse_web_line(
            '192.0.2.10 - admin [29/Dec/2026:08:10:03 +0000] '
            '"GET / HTTP/1.1" 200 2048')
        self.assertEqual(event.detail["status"], 200)
        self.assertEqual(event.user, "admin")
        self.assertFalse(event.detail["sensitive_path"])

    def test_timezone_offset_converted_to_utc(self):
        event = parse_web_line(
            '192.0.2.10 - - [29/Dec/2026:10:10:03 +0200] '
            '"GET / HTTP/1.1" 200 2048 "-" "Mozilla/5.0"')
        self.assertEqual(event.timestamp, datetime(2026, 12, 29, 8, 10, 3))

    def test_query_string_kept_but_ignored_for_sensitivity(self):
        event = parse_web_line(
            '192.0.2.10 - - [29/Dec/2026:08:10:03 +0000] '
            '"GET /search?q=/.env HTTP/1.1" 200 512 "-" "Mozilla/5.0"')
        self.assertFalse(event.detail["sensitive_path"])

    def test_garbage_line_is_none(self):
        self.assertIsNone(parse_web_line("hello world"))
        self.assertIsNone(parse_web_line(
            '999.1.1.1 - - [29/Dec/2026:08:10:03 +0000] '
            '"GET / HTTP/1.1" 200 512 "-" "x"'))

    def test_sensitive_path_fragments(self):
        for path in ("/.env", "/.git/config", "/wp-admin/", "/WP-LOGIN.php",
                     "/phpmyadmin/", "/../../etc/passwd", "/backup.sql"):
            self.assertTrue(is_sensitive_path(path), path)
        for path in ("/", "/about", "/style.css", "/environment"):
            self.assertFalse(is_sensitive_path(path), path)

    def test_parse_web_log_sorts_by_time(self):
        events, unparsed = parse_web_log([
            '192.0.2.10 - - [29/Dec/2026:09:00:00 +0000] '
            '"GET /b HTTP/1.1" 200 1 "-" "x"',
            '192.0.2.10 - - [29/Dec/2026:08:00:00 +0000] '
            '"GET /a HTTP/1.1" 200 1 "-" "x"',
        ])
        self.assertEqual([e.detail["path"] for e in events], ["/a", "/b"])
        self.assertEqual(unparsed, 0)


if __name__ == "__main__":
    unittest.main()
