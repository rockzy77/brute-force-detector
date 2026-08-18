import argparse
import csv
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

LOG_LINE_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Accepted|Failed) password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[\d.]+) port (?P<port>\d+)"
)

FAIL_THRESHOLD = 8          
WINDOW_MINUTES = 2         
IMPOSSIBLE_TRAVEL_MINUTES = 10


def parse_log(path):
    events = []
    year = datetime.now().year
    with open(path) as f:
        for line in f:
            m = LOG_LINE_RE.match(line.strip())
            if not m:
                continue
            d = m.groupdict()
            ts = datetime.strptime(f"{year} {d['ts']}", "%Y %b %d %H:%M:%S")
            events.append({
                "ts": ts,
                "result": "success" if d["result"] == "Accepted" else "fail",
                "user": d["user"],
                "ip": d["ip"],
            })
    events.sort(key=lambda e: e["ts"])
    return events


def detect_brute_force(events):
    findings = []
    by_ip = defaultdict(list)
    for e in events:
        if e["result"] == "fail":
            by_ip[e["ip"]].append(e)

    for ip, fails in by_ip.items():
        window = []
        for e in fails:
            window.append(e)
            window = [w for w in window if e["ts"] - w["ts"] <= timedelta(minutes=WINDOW_MINUTES)]
            if len(window) == FAIL_THRESHOLD:
                findings.append({
                    "type": "brute_force_burst",
                    "severity": "high",
                    "ip": ip,
                    "start": window[0]["ts"],
                    "end": window[-1]["ts"],
                    "attempt_count": len(window),
                    "users_tried": sorted({w["user"] for w in window}),
                    "detail": f"{len(window)} failed logins from {ip} in "
                              f"{(window[-1]['ts'] - window[0]['ts']).seconds}s",
                })
    return findings


def escalate_burst_then_success(events, burst_findings):
    successes_by_ip = defaultdict(list)
    for e in events:
        if e["result"] == "success":
            successes_by_ip[e["ip"]].append(e["ts"])

    for finding in burst_findings:
        ip = finding["ip"]
        for succ_ts in successes_by_ip.get(ip, []):
            if finding["end"] <= succ_ts <= finding["end"] + timedelta(minutes=5):
                finding["severity"] = "critical"
                finding["detail"] += f" -> SUCCESSFUL LOGIN at {succ_ts.strftime('%H:%M:%S')} (likely compromise)"
                break
    return burst_findings


def detect_impossible_travel(events):
    findings = []
    by_user = defaultdict(list)
    for e in events:
        if e["result"] == "success":
            by_user[e["user"]].append(e)

    for user, logins in by_user.items():
        for i in range(1, len(logins)):
            prev, cur = logins[i - 1], logins[i]
            if prev["ip"] != cur["ip"] and (cur["ts"] - prev["ts"]) <= timedelta(minutes=IMPOSSIBLE_TRAVEL_MINUTES):
                findings.append({
                    "type": "impossible_travel",
                    "severity": "medium",
                    "ip": f"{prev['ip']} -> {cur['ip']}",
                    "start": prev["ts"],
                    "end": cur["ts"],
                    "attempt_count": 2,
                    "users_tried": [user],
                    "detail": f"user '{user}' logged in from {prev['ip']} then {cur['ip']} "
                              f"within {(cur['ts'] - prev['ts']).seconds // 60} min",
                })
    return findings


def write_report(findings, out_path):
    findings.sort(key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3}[f["severity"]])
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "type", "severity", "ip", "start", "end", "attempt_count", "users_tried", "detail"
        ])
        writer.writeheader()
        for row in findings:
            row = dict(row)
            row["users_tried"] = ",".join(row["users_tried"])
            writer.writerow(row)


def main():
    parser = argparse.ArgumentParser(description="Detect brute-force / suspicious SSH logins")
    parser.add_argument("logfile", help="path to sshd auth log")
    parser.add_argument("--out", default="report.csv", help="CSV report output path")
    args = parser.parse_args()

    events = parse_log(args.logfile)
    if not events:
        print("No matching sshd log lines found — check the log format.", file=sys.stderr)
        sys.exit(1)

    burst_findings = detect_brute_force(events)
    burst_findings = escalate_burst_then_success(events, burst_findings)
    travel_findings = detect_impossible_travel(events)
    all_findings = burst_findings + travel_findings

    write_report(all_findings, args.out)

    print(f"Parsed {len(events)} auth events.")
    print(f"Found {len(all_findings)} finding(s):\n")
    for f in sorted(all_findings, key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3}[x["severity"]]):
        print(f"  [{f['severity'].upper():8}] {f['type']:20} {f['ip']:30} {f['detail']}")
    print(f"\nFull report written to {args.out}")


if __name__ == "__main__":
    main()
