# SSH Brute-Force Detector
_This was built during the term as a course project and uploaded to GitHub at the end of the term, so the history here starts with a single upload._

A Python command-line tool that reads a Linux SSH log and finds **brute-force attacks**: IP addresses guessing password after password to get into a server. It also catches the most dangerous case, when an attacker **fails many times and then gets in**.

No installs needed. It uses only Python's standard library.

---

## Why this project

SSH is how people log in to Linux servers remotely. Any server on the internet gets hit by bots that try common usernames (`root`, `admin`, `test`...) and common passwords all day long. This is called a brute-force attack ([MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/)).

Every attempt is written to a log file (`/var/log/auth.log` on Ubuntu). A security analyst in a SOC (Security Operations Center) reads logs like this to answer three questions:

1. **Is someone attacking us?** (lots of failed logins from one IP)
2. **What are they trying?** (which usernames, and when)
3. **Did they get in?** (a successful login right after many failures)

This tool answers all three automatically.

## What it does

- Counts failed logins for each IP address
- Flags any IP that hits the alert rule (default: **5 or more failed logins**)
- Raises a **possible break-in** alert when an IP succeeds after reaching the rule
- Lists the usernames each attacker tried, and when the attack started and ended
- Handles real-world log quirks:
  - lines like `message repeated 5 times: [...]` (Linux squashes repeated lines; this counts them correctly)
  - both the classic timestamp format (`Dec 18 02:14:03`) and the newer Ubuntu 24.04+ format (`2026-12-18T02:14:03...`)
  - logins with an `invalid user` (usernames that don't exist on the server)
- Saves results to a CSV file if you want to open them in Excel

## How it works

1. **Read** the log one line at a time.
2. **Match** each line against patterns (regular expressions) for "Failed password" and "Accepted password/publickey". Everything else (cron jobs, sudo, disconnects) is ignored.
3. **Keep a record per IP**: number of failures, usernames tried, first and last time seen, and any successful logins. Each successful login also stores how many failures came *before* it.
4. **Apply two rules**:
   - failures ≥ threshold → **SUSPICIOUS**
   - a successful login that came after failures ≥ threshold → **POSSIBLE BREAK-IN**
5. **Print a report**, most serious findings first.

## How to run it

Requires Python 3.8 or newer.

```bash
# Run on the included sample log
python detector.py sample_logs/auth.log

# Change the alert rule to 10 failed logins
python detector.py sample_logs/auth.log --threshold 10

# Also save the results to a CSV file
python detector.py sample_logs/auth.log --csv report.csv

# On a real Ubuntu server (reading auth.log needs admin rights)
sudo python3 detector.py /var/log/auth.log
```

## Example output

Running it on the included sample log:

```
SSH Brute-Force Detector - report for sample_logs/auth.log
==============================================================================
Lines read: 77   Failed logins: 34   Successful logins: 3
Alert rule: 5 or more failed logins from one IP

[!!] POSSIBLE BREAK-INS (many failed logins, then a successful one)
     198.51.100.23 failed 7 times, then logged in as 'admin' at Dec 18 03:02:44

[!]  SUSPICIOUS IPs (3 found)
     IP address      Failed   First seen          Last seen           Usernames tried
     203.0.113.45        14   Dec 18 02:14:03     Dec 18 02:14:55     admin, ftpuser, guest, oracle (+5 more)
     192.0.2.150          9   Dec 18 11:20:04     Dec 18 11:21:28     deploy, git, jenkins
     198.51.100.23        7   Dec 18 03:01:10     Dec 18 03:02:44     admin

[i]  2 IP(s) had a few failed logins but stayed under the rule (probably typos): 192.0.2.77, 192.168.56.10
```

**Reading the results:**

- `203.0.113.45` is a typical bot. It tried 9 different usernames in under a minute.
- `198.51.100.23` is the real problem. It guessed the `admin` password on the 8th try. In the sample log, the same account then runs `sudo cat /etc/shadow` (an attempt to read the server's password hashes), so this would be escalated as an incident.
- `192.168.56.10` is a normal user who mistyped their password once and then logged in. The tool correctly does **not** flag this.

## Testing

The project has 13 unit tests. They cover the parsing, both timestamp formats, the "message repeated" quirk, the detection rules, and the full sample log.

```bash
python -m unittest discover tests
```

## Project structure

```
ssh-brute-force-detector/
├── detector.py            # the tool
├── sample_logs/
│   └── auth.log           # realistic sample SSH log with a known attack story
├── tests/
│   └── test_detector.py   # unit tests
├── LICENSE
└── README.md
```

The sample log is made up for this project. All its IP addresses come from ranges reserved for documentation (RFC 5737) or from a private lab network, so none of them belong to real people.

## Skills used

Python · regular expressions · log analysis · Linux authentication logs · writing detection rules · unit testing · command-line tools

## Ideas for next steps

- **Time windows:** flag "5 failures within 60 seconds" instead of 5 failures in total, so slow attacks and fast attacks can be told apart
- **Run it on real data:** brute-force my own lab VM from Kali Linux, then run the detector on that VM's `auth.log`
- **Windows support:** read Windows Security logs (Event ID 4625 = failed logon, 4624 = successful logon)
- **Response:** suggest or create firewall rules to block flagged IPs (what tools like Fail2ban do)

## Disclaimer

Built for learning. Only analyze logs from systems you own or are authorized to monitor.
