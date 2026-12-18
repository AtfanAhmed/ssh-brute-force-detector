"""
Tests for detector.py

Run them from the project folder with:
    python -m unittest discover tests
"""

import os
import sys
import unittest

PROJECT_DIR = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, PROJECT_DIR)

from detector import analyze, find_break_ins, find_suspicious  # noqa: E402


def fail(ip, user="root", port=50000, time="Dec 18 02:14:03"):
    return f"{time} host sshd[100]: Failed password for {user} from {ip} port {port} ssh2"


def accept(ip, user="labuser", port=50000, time="Dec 18 09:00:11"):
    return f"{time} host sshd[200]: Accepted password for {user} from {ip} port {port} ssh2"


class TestParsing(unittest.TestCase):

    def test_counts_failed_logins_per_ip(self):
        lines = [fail("10.0.0.1"), fail("10.0.0.1"), fail("10.0.0.2")]
        activity, totals = analyze(lines)
        self.assertEqual(activity["10.0.0.1"].failed, 2)
        self.assertEqual(activity["10.0.0.2"].failed, 1)
        self.assertEqual(totals["failed"], 3)

    def test_reads_username_for_invalid_users(self):
        line = ("Dec 18 02:14:20 host sshd[2215]: Failed password for invalid user admin "
                "from 203.0.113.45 port 51302 ssh2")
        activity, _ = analyze([line])
        self.assertEqual(activity["203.0.113.45"].users_tried, {"admin"})

    def test_message_repeated_counts_as_many(self):
        lines = [
            fail("203.0.113.45"),
            "Dec 18 02:14:15 host sshd[2211]: message repeated 5 times: "
            "[ Failed password for root from 203.0.113.45 port 51234 ssh2]",
        ]
        activity, _ = analyze(lines)
        self.assertEqual(activity["203.0.113.45"].failed, 6)

    def test_newer_ubuntu_timestamp_format(self):
        line = ("2026-12-18T02:14:03.123456-08:00 host sshd[100]: Failed password for root "
                "from 10.0.0.9 port 50000 ssh2")
        activity, _ = analyze([line])
        self.assertEqual(activity["10.0.0.9"].first_seen, "2026-12-18T02:14:03")

    def test_unrelated_lines_are_ignored(self):
        lines = [
            "Dec 18 00:17:01 host CRON[1021]: pam_unix(cron:session): session opened for user root",
            "Dec 18 02:14:16 host sshd[2211]: error: maximum authentication attempts exceeded "
            "for root from 203.0.113.45 port 51234 ssh2 [preauth]",
            "Dec 18 02:14:18 host sshd[2215]: Invalid user admin from 203.0.113.45 port 51302",
        ]
        activity, totals = analyze(lines)
        self.assertEqual(activity, {})
        self.assertEqual(totals["lines"], 3)


class TestDetectionRules(unittest.TestCase):

    def test_only_ips_at_or_over_threshold_are_suspicious(self):
        lines = [fail("10.0.0.1")] * 5 + [fail("10.0.0.2")] * 4
        activity, _ = analyze(lines)
        flagged = [ip for ip, _ in find_suspicious(activity, threshold=5)]
        self.assertEqual(flagged, ["10.0.0.1"])

    def test_login_after_many_failures_is_a_break_in(self):
        lines = [fail("10.0.0.1", user="admin")] * 7 + [accept("10.0.0.1", user="admin")]
        activity, _ = analyze(lines)
        break_ins = find_break_ins(activity, threshold=5)
        self.assertEqual(len(break_ins), 1)
        ip, user, _, failures_before = break_ins[0]
        self.assertEqual((ip, user, failures_before), ("10.0.0.1", "admin", 7))

    def test_login_after_one_typo_is_not_a_break_in(self):
        lines = [fail("192.168.56.10", user="labuser"), accept("192.168.56.10")]
        activity, _ = analyze(lines)
        self.assertEqual(find_break_ins(activity, threshold=5), [])

    def test_failures_after_a_login_do_not_count_toward_it(self):
        lines = [accept("10.0.0.1")] + [fail("10.0.0.1")] * 10
        activity, _ = analyze(lines)
        self.assertEqual(find_break_ins(activity, threshold=5), [])


class TestSampleLog(unittest.TestCase):
    """The sample log has a known story, so we know exactly what should be found."""

    @classmethod
    def setUpClass(cls):
        path = os.path.join(PROJECT_DIR, "sample_logs", "auth.log")
        with open(path, encoding="utf-8") as f:
            cls.activity, cls.totals = analyze(f)

    def test_totals(self):
        self.assertEqual(self.totals["failed"], 34)
        self.assertEqual(self.totals["accepted"], 3)

    def test_suspicious_ips_worst_first(self):
        flagged = [(ip, rec.failed) for ip, rec in find_suspicious(self.activity, 5)]
        self.assertEqual(flagged, [("203.0.113.45", 14), ("192.0.2.150", 9), ("198.51.100.23", 7)])

    def test_the_one_break_in(self):
        break_ins = find_break_ins(self.activity, 5)
        self.assertEqual(break_ins, [("198.51.100.23", "admin", "Dec 18 03:02:44", 7)])

    def test_attacker_tried_many_usernames(self):
        self.assertEqual(len(self.activity["203.0.113.45"].users_tried), 9)


if __name__ == "__main__":
    unittest.main()
