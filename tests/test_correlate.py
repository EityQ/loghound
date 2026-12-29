import unittest
from datetime import datetime, timedelta

from loghound.correlate import analyze, severity_for_score
from loghound.events import Event

BASE = datetime(2026, 12, 29, 2, 0, 0)
IP = "203.0.113.45"


def failure(minutes, user="deploy", ip=IP):
    return Event(BASE + timedelta(minutes=minutes), "auth_failure",
                 ip=ip, user=user,
                 detail={"method": "password", "invalid_user": False})


def success(minutes, user="deploy", ip=IP):
    return Event(BASE + timedelta(minutes=minutes), "auth_success",
                 ip=ip, user=user, detail={"method": "password"})


def web(minutes, path="/x", status=404, ip=IP, sensitive=False):
    return Event(BASE + timedelta(minutes=minutes), "web_request", ip=ip,
                 detail={"method": "GET", "path": path, "status": status,
                         "sensitive_path": sensitive})


def sudo(minutes, user="deploy", command="/bin/bash", target="root"):
    return Event(BASE + timedelta(minutes=minutes), "sudo", user=user,
                 detail={"target_user": target, "command": command})


def finding_types(actor):
    return [f.kind for f in actor.findings]


class TestDetectionThresholds(unittest.TestCase):
    def test_brute_force_at_threshold(self):
        actors, _ = analyze([failure(i) for i in range(10)], [])
        self.assertEqual(len(actors), 1)
        self.assertIn("brute_force", finding_types(actors[0]))
        self.assertEqual(actors[0].score, 25)
        self.assertEqual(actors[0].severity, "medium")

    def test_brute_force_below_threshold_not_reported(self):
        actors, summary = analyze([failure(i) for i in range(9)], [])
        self.assertEqual(actors, [])
        self.assertEqual(summary["actors_seen"], 1)
        self.assertEqual(summary["actors_reported"], 0)

    def test_brute_force_spread_outside_window_does_not_fire(self):
        # 12 failures, but one every 20 minutes: no 60-minute window
        # contains 10 of them.
        actors, _ = analyze([failure(i * 20) for i in range(12)], [])
        self.assertEqual(actors, [])

    def test_window_boundary_is_inclusive(self):
        events = [failure(0)] * 1 + [failure(60) for _ in range(9)]
        actors, _ = analyze(events, [])
        self.assertIn("brute_force", finding_types(actors[0]))

    def test_password_spraying_distinct_users(self):
        events = [failure(i, user="user%d" % i) for i in range(5)]
        actors, _ = analyze(events, [])
        self.assertIn("password_spraying", finding_types(actors[0]))
        self.assertNotIn("brute_force", finding_types(actors[0]))

    def test_spraying_counts_invalid_user_lines(self):
        events = [failure(i, user="user%d" % i) for i in range(3)]
        events += [Event(BASE + timedelta(minutes=10 + i), "invalid_user",
                         ip=IP, user="ghost%d" % i)
                   for i in range(2)]
        actors, _ = analyze(events, [])
        self.assertIn("password_spraying", finding_types(actors[0]))

    def test_success_after_failures(self):
        events = [failure(i) for i in range(5)] + [success(10)]
        actors, _ = analyze(events, [])
        finding = [f for f in actors[0].findings
                   if f.kind == "success_after_failures"][0]
        self.assertEqual(finding.evidence["failures_before"], 5)
        self.assertEqual(finding.evidence["failures_same_user"], 5)

    def test_clean_success_is_info_actor(self):
        actors, _ = analyze([success(0, user="admin", ip="192.0.2.10")],
                            [])
        self.assertEqual(len(actors), 1)
        self.assertEqual(actors[0].score, 0)
        self.assertEqual(actors[0].severity, "info")
        self.assertIn("no burst of preceding failures",
                      actors[0].story[0])

    def test_not_found_burst_and_sensitive_probing(self):
        events = [web(i) for i in range(10)]
        events += [web(20 + i, path="/.env", sensitive=True)
                   for i in range(3)]
        actors, _ = analyze([], events)
        self.assertEqual(set(finding_types(actors[0])),
                         {"not_found_burst", "sensitive_path_probing"})
        self.assertEqual(actors[0].score, 25)

    def test_normal_browsing_not_reported(self):
        events = [web(i, path="/page", status=200) for i in range(20)]
        actors, summary = analyze([], events)
        self.assertEqual(actors, [])
        self.assertEqual(summary["actors_seen"], 1)


class TestAttributionAndScoring(unittest.TestCase):
    def test_sudo_attributed_by_username_match(self):
        events = [success(0), sudo(5)]
        actors, _ = analyze(events, [])
        self.assertIn("privilege_escalation", finding_types(actors[0]))
        self.assertEqual(actors[0].score, 10)  # routine-admin weight
        self.assertEqual(actors[0].severity, "low")

    def test_sudo_weight_doubled_after_compromise(self):
        events = [failure(i) for i in range(6)] + [success(10), sudo(12)]
        actors, _ = analyze(events, [])
        finding = [f for f in actors[0].findings
                   if f.kind == "privilege_escalation"][0]
        self.assertEqual(finding.weight, 20)
        self.assertTrue(finding.evidence["contextual_weight_doubled"])
        self.assertTrue(finding.evidence["shell_obtained"])

    def test_sudo_by_other_user_not_attributed_to_actor(self):
        events = [success(0, user="deploy"),
                  sudo(5, user="someoneelse")]
        actors, _ = analyze(events, [])
        by_label = {a.label: a for a in actors}
        self.assertNotIn("privilege_escalation",
                         finding_types(by_label[IP]))
        self.assertIn("unattributed local activity", by_label)

    def test_user_created_attributed_by_timing_low_confidence(self):
        events = [success(0),
                  Event(BASE + timedelta(minutes=3), "user_created",
                        detail={"new_user": "backup"})]
        actors, _ = analyze(events, [])
        finding = [f for f in actors[0].findings
                   if f.kind == "persistence_new_user"][0]
        self.assertEqual(finding.confidence, "low")
        self.assertEqual(finding.evidence["new_users"], ["backup"])

    def test_user_created_outside_window_unattributed(self):
        events = [success(0),
                  Event(BASE + timedelta(hours=5), "user_created",
                        detail={"new_user": "backup"})]
        actors, _ = analyze(events, [])
        labels = {a.label for a in actors}
        self.assertIn("unattributed local activity", labels)

    def test_sudo_useradd_counts_as_persistence(self):
        events = [success(0),
                  sudo(3, command="/usr/sbin/useradd -m backup")]
        actors, _ = analyze(events, [])
        self.assertIn("persistence_new_user", finding_types(actors[0]))

    def test_authorized_keys_finding(self):
        events = [success(0),
                  Event(BASE + timedelta(minutes=4), "authorized_keys",
                        user="deploy",
                        detail={"message": "modified "
                                "/home/deploy/.ssh/authorized_keys"})]
        actors, _ = analyze(events, [])
        finding = [f for f in actors[0].findings
                   if f.kind == "persistence_authorized_keys"][0]
        self.assertEqual(finding.confidence, "medium")

    def test_score_capped_at_100(self):
        events = [failure(i) for i in range(15)]
        events += [failure(20 + i, user="spray%d" % i) for i in range(6)]
        events += [success(30), sudo(32),
                   Event(BASE + timedelta(minutes=33), "user_created",
                         detail={"new_user": "backup"}),
                   Event(BASE + timedelta(minutes=34), "authorized_keys",
                         user="deploy", detail={"message": "x"})]
        web_events = [web(i) for i in range(12)]
        web_events += [web(15 + i, path="/.env", sensitive=True)
                       for i in range(4)]
        actors, _ = analyze(events, web_events)
        self.assertEqual(actors[0].score, 100)
        self.assertEqual(actors[0].severity, "critical")

    def test_severity_bands(self):
        self.assertEqual(severity_for_score(0), "info")
        self.assertEqual(severity_for_score(24), "low")
        self.assertEqual(severity_for_score(25), "medium")
        self.assertEqual(severity_for_score(49), "medium")
        self.assertEqual(severity_for_score(50), "high")
        self.assertEqual(severity_for_score(74), "high")
        self.assertEqual(severity_for_score(75), "critical")
        self.assertEqual(severity_for_score(100), "critical")

    def test_actors_sorted_by_score_descending(self):
        events = [failure(i, ip="203.0.113.99") for i in range(10)]
        events += [success(0, user="admin", ip="192.0.2.10")]
        actors, _ = analyze(events, [])
        self.assertEqual([a.ip for a in actors],
                         ["203.0.113.99", "192.0.2.10"])

    def test_story_is_chronological(self):
        events = [failure(i) for i in range(12)] + [success(20), sudo(22)]
        actors, _ = analyze(events, [])
        story = actors[0].story
        self.assertIn("Brute force", story[0])
        self.assertIn("Successful", story[1])
        self.assertIn("Privilege escalation", story[2])


if __name__ == "__main__":
    unittest.main()
