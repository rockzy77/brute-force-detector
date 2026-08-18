# SSH Brute-Force & Suspicious Login Detector

A small SOC-style triage tool: parses SSH auth logs and flags brute-force
login bursts, brute-force-that-succeeded (the pattern that actually
matters), and impossible-travel logins — without needing a SIEM.

## Why this exists

Most "hello world" security projects either scan a single log line or
just count failed logins globally. Real SOC triage cares about three
things this tool models explicitly:

1. **Bursts, not totals.** A sliding time window per source IP means a
   burst of 8 failures in 30 seconds is flagged even if it's surrounded
   by unrelated normal traffic — a global counter would either miss
   fast bursts or drown in false positives from slow scattered failures.
2. **Escalation on success.** A brute-force burst that is *followed by*
   a successful login from the same IP is automatically escalated to
   `critical`, because that's the difference between "someone tried the
   door" and "someone got in."
3. **Impossible travel.** Same user, two different source IPs, minutes
   apart — a classic account-compromise signal independent of failed
   logins entirely.

A Sigma-format detection rule (`rules/brute_force_ssh.yml`) documents the
same logic in the industry-standard format used by real SIEM/EDR
platforms, so the detection logic isn't locked inside a Python script.

## Usage

```bash
# 1. generate a synthetic sample log (or point at your own auth.log)
python generate_sample_log.py

# 2. run the detector
python detect.py data/auth.log --out report.csv
```

No third-party dependencies — stdlib only (`re`, `csv`, `collections`,
`datetime`), so it runs anywhere Python 3 runs.

### Example output

```
Parsed 87 auth events.
Found 3 finding(s):

  [CRITICAL] brute_force_burst    185.220.101.7    8 failed logins from 185.220.101.7 in 34s -> SUCCESSFUL LOGIN at 11:12:41 (likely compromise)
  [HIGH    ] brute_force_burst    45.153.160.140   8 failed logins from 45.153.160.140 in 49s
  [MEDIUM  ] impossible_travel    192.168.1.44 -> 203.0.113.55   user 'jsmith' logged in from 192.168.1.44 then 203.0.113.55 within 4 min

Full report written to report.csv
```

## How the sample data is constructed

`generate_sample_log.py` produces a realistic `auth.log` with five
patterns baked in, so the detector's precision can actually be checked
by eye:

- ~25 normal, legitimate logins spread through the day (should **not**
  be flagged)
- a handful of isolated failed logins from typos (should **not** be
  flagged — below the burst threshold)
- one brute-force burst that ends in a successful login (**should** be
  flagged critical)
- one brute-force burst that never succeeds (**should** be flagged high)
- one impossible-travel pair (**should** be flagged medium)

## Tuning

Detection thresholds live at the top of `detect.py`:

```python
FAIL_THRESHOLD = 8            # failed attempts from one IP...
WINDOW_MINUTES = 2            # ...within this many minutes = brute force
IMPOSSIBLE_TRAVEL_MINUTES = 10
```

## Possible extensions

- Feed real `/var/log/auth.log` data instead of the synthetic generator
- Add GeoIP lookups to make "impossible travel" actually distance-aware
  rather than just "different IP"
- Convert the Sigma rules to a real backend (e.g. `sigma-cli` -> Splunk
  SPL / Elastic EQL) and run them against a live SIEM
- Add a simple allowlist for known jump-boxes/NAT gateways to cut down
  false positives on shared IPs

## Author

Ali Mohammed Manzoor — built as a companion project to demonstrate
practical SOC alert-triage logic alongside the *Hybrid Intrusion
Detection System Using AI Agents* MSc project (ML + LLM-agent based
alert triage on CICIDS2017).
