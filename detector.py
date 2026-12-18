#!/usr/bin/env python3
"""
SSH Brute-Force Detector
------------------------
Reads a Linux SSH login log (for example /var/log/auth.log) and looks for
signs of a brute-force attack: someone trying password after password to
break into an account.

It reports two things:
  1. Suspicious IPs     - IP addresses with too many failed logins.
  2. Possible break-ins - IP addresses that failed many times and THEN
                          logged in successfully (the attack may have worked).

Uses only Python's standard library, so there is nothing to install.

Usage:
    python detector.py sample_logs/auth.log
    python detector.py sample_logs/auth.log --threshold 10
    python detector.py sample_logs/auth.log --csv report.csv
"""

import argparse
import csv
import re
import sys
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# 1. Patterns: what the log lines we care about look like
# ---------------------------------------------------------------------------

# A failed login looks like one of these:
#   Dec 18 02:14:03 lab-ubuntu sshd[2211]: Failed password for root from 203.0.113.45 port 51234 ssh2
#   Dec 18 02:16:07 lab-ubuntu sshd[2215]: Failed password for invalid user admin from 203.0.113.45 port 51302 ssh2
# ("invalid user" means that username doesn't even exist on the server.)
FAILED_LOGIN = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)

# A successful login looks like:
#   Dec 18 09:00:11 lab-ubuntu sshd[3310]: Accepted password for labuser from 192.168.56.10 port 50310 ssh2
ACCEPTED_LOGIN = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)

# Linux squashes identical lines in a row into one line, like:
#   ... sshd[2211]: message repeated 5 times: [ Failed password for root from 203.0.113.45 port 51234 ssh2]
# That one line really means 5 more failed logins, so we have to count it as 5.
REPEATED = re.compile(r"message repeated (?P<times>\d+) times")

# The time at the start of each line. Two common formats:
#   Older/classic Linux:     "Dec 18 02:14:03"
#   Newer Ubuntu (24.04+):   "2026-12-18T02:14:03.123456-08:00"  (we keep the part up to the seconds)
TIMESTAMP = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2})"
)


# ---------------------------------------------------------------------------
# 2. A small "record" that holds everything we learn about one IP address
# ---------------------------------------------------------------------------

@dataclass
class IPActivity:
    failed: int = 0                                  # how many failed logins from this IP
    users_tried: set = field(default_factory=set)    # which usernames it tried
    first_seen: str = ""                             # time of its first login attempt
    last_seen: str = ""                              # time of its latest login attempt
    logins: list = field(default_factory=list)       # successful logins: (user, time, failures before it)


# ---------------------------------------------------------------------------
# 3. Read the log and fill in one record per IP
# ---------------------------------------------------------------------------

def analyze(lines):
    """Go through the log line by line and build one IPActivity per IP address.

    Returns two things:
      activity -> {"203.0.113.45": IPActivity(...), ...}
      totals   -> {"lines": ..., "failed": ..., "accepted": ...}
    """
    activity = {}
    totals = {"lines": 0, "failed": 0, "accepted": 0}

    for line in lines:
        totals["lines"] += 1

        time_match = TIMESTAMP.match(line)
        time = time_match.group("time") if time_match else "unknown time"

        # --- Is it a FAILED login? ---
        failed = FAILED_LOGIN.search(line)
        if failed:
            ip = failed.group("ip")
            record = activity.setdefault(ip, IPActivity())  # get this IP's record (or make a new one)

            repeated = REPEATED.search(line)
            count = int(repeated.group("times")) if repeated else 1

            record.failed += count
            record.users_tried.add(failed.group("user"))
            _update_times(record, time)
            totals["failed"] += count
            continue

        # --- Is it a SUCCESSFUL login? ---
        accepted = ACCEPTED_LOGIN.search(line)
        if accepted:
            ip = accepted.group("ip")
            record = activity.setdefault(ip, IPActivity())
            # Remember how many failures this IP had BEFORE it got in.
            record.logins.append((accepted.group("user"), time, record.failed))
            _update_times(record, time)
            totals["accepted"] += 1

        # Any other line (cron jobs, sudo, disconnects...) is ignored.

    return activity, totals


def _update_times(record, time):
    """Save the first time we saw this IP, and keep updating the latest time."""
    if not record.first_seen:
        record.first_seen = time
    record.last_seen = time


# ---------------------------------------------------------------------------
# 4. Detection rules
# ---------------------------------------------------------------------------

def find_suspicious(activity, threshold):
    """IPs with at least `threshold` failed logins, worst first."""
    suspicious = [(ip, rec) for ip, rec in activity.items() if rec.failed >= threshold]
    suspicious.sort(key=lambda item: item[1].failed, reverse=True)
    return suspicious


def find_break_ins(activity, threshold):
    """Successful logins that came AFTER at least `threshold` failures from the same IP."""
    break_ins = []
    for ip, rec in activity.items():
        for user, time, failures_before in rec.logins:
            if failures_before >= threshold:
                break_ins.append((ip, user, time, failures_before))
    return break_ins


# ---------------------------------------------------------------------------
# 5. Output: a readable report, and an optional CSV file
# ---------------------------------------------------------------------------

def print_report(path, activity, totals, threshold):
    suspicious = find_suspicious(activity, threshold)
    break_ins = find_break_ins(activity, threshold)
    below_rule = sorted(ip for ip, rec in activity.items() if 0 < rec.failed < threshold)

    print(f"SSH Brute-Force Detector - report for {path}")
    print("=" * 78)
    print(f"Lines read: {totals['lines']}   Failed logins: {totals['failed']}   "
          f"Successful logins: {totals['accepted']}")
    print(f"Alert rule: {threshold} or more failed logins from one IP\n")

    # Most serious finding first.
    if break_ins:
        print("[!!] POSSIBLE BREAK-INS (many failed logins, then a successful one)")
        for ip, user, time, failures_before in break_ins:
            print(f"     {ip} failed {failures_before} times, then logged in as '{user}' at {time}")
        print()

    if suspicious:
        print(f"[!]  SUSPICIOUS IPs ({len(suspicious)} found)")
        print(f"     {'IP address':<16}{'Failed':>6}   {'First seen':<20}{'Last seen':<20}Usernames tried")
        for ip, rec in suspicious:
            print(f"     {ip:<16}{rec.failed:>6}   {rec.first_seen:<20}{rec.last_seen:<20}"
                  f"{_short_list(rec.users_tried)}")
        print()
    else:
        print("[OK] No IP reached the alert rule.\n")

    if below_rule:
        print(f"[i]  {len(below_rule)} IP(s) had a few failed logins but stayed under the rule "
              f"(probably typos): {', '.join(below_rule)}")


def save_csv(path, activity, threshold):
    """Save one row per IP, so the results can be opened in Excel."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "failed_logins", "usernames_tried", "first_seen",
                         "last_seen", "successful_logins", "flag"])
        by_most_failures = sorted(activity.items(), key=lambda item: item[1].failed, reverse=True)
        for ip, rec in by_most_failures:
            if any(failures_before >= threshold for _, _, failures_before in rec.logins):
                flag = "POSSIBLE BREAK-IN"
            elif rec.failed >= threshold:
                flag = "SUSPICIOUS"
            else:
                flag = "ok"
            writer.writerow([ip, rec.failed, " ".join(sorted(rec.users_tried)),
                             rec.first_seen, rec.last_seen, len(rec.logins), flag])


def _short_list(items, limit=4):
    """Turn a long set of names into 'a, b, c, d (+3 more)'."""
    items = sorted(items)
    if len(items) <= limit:
        return ", ".join(items)
    return ", ".join(items[:limit]) + f" (+{len(items) - limit} more)"


# ---------------------------------------------------------------------------
# 6. Command-line entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Find brute-force login attempts in a Linux SSH log.")
    parser.add_argument("logfile", help="path to the log file, e.g. /var/log/auth.log")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                        help="failed logins from one IP before it gets flagged (default: 5)")
    parser.add_argument("--csv", metavar="FILE", help="also save the results to a CSV file")
    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("--threshold must be 1 or more")

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            activity, totals = analyze(f)
    except FileNotFoundError:
        sys.exit(f"Error: can't find '{args.logfile}'. Check the path and try again.")
    except PermissionError:
        sys.exit(f"Error: no permission to read '{args.logfile}'. On Linux, try again with sudo.")

    print_report(args.logfile, activity, totals, args.threshold)

    if args.csv:
        save_csv(args.csv, activity, args.threshold)
        print(f"\nSaved results to {args.csv}")


if __name__ == "__main__":
    main()
