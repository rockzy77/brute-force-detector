"""
generate_sample_log.py

Generates a synthetic SSH auth log (Linux /var/log/auth.log style) so the
detector has something realistic to run against out of the box.

The synthetic data includes:
  - normal legitimate logins scattered through business hours
  - one classic brute-force burst (many failed attempts from a single IP
    in a short window, followed by a success -> credential-stuffing pattern)
  - a handful of scattered failed logins that are NOT a brute force
    (below the threshold), to prove the detector doesn't just flag
    everything
  - one "impossible travel" style pair: same user, two different IPs,
    logins a few minutes apart

Run:
    python generate_sample_log.py
Produces:
    data/auth.log
"""

import random
from datetime import datetime, timedelta

random.seed(42)

USERS = ["root", "admin", "deploy", "ubuntu", "svc-backup", "jsmith"]
NORMAL_IPS = ["10.0.0.12", "10.0.0.45", "192.168.1.20", "192.168.1.44"]
ATTACKER_IP = "185.220.101.7"
SECOND_ATTACKER_IP = "45.153.160.140"

HOSTNAME = "prod-web-01"
lines = []

start = datetime(2026, 8, 17, 6, 0, 0)


def fmt(ts):
    return ts.strftime("%b %d %H:%M:%S")


def sshd_line(ts, event, user, ip, port=random.randint(40000, 60000)):
    if event == "fail":
        msg = f"Failed password for {user} from {ip} port {port} ssh2"
    elif event == "invalid":
        msg = f"Failed password for invalid user {user} from {ip} port {port} ssh2"
    else:
        msg = f"Accepted password for {user} from {ip} port {port} ssh2"
    return f"{fmt(ts)} {HOSTNAME} sshd[{random.randint(1000,9999)}]: {msg}"


# --- 1. Normal daytime logins, spread out ---
ts = start
for _ in range(25):
    ts += timedelta(minutes=random.randint(15, 90))
    user = random.choice(USERS[:4])
    ip = random.choice(NORMAL_IPS)
    lines.append(sshd_line(ts, "success", user, ip))

# --- 2. A handful of isolated failed logins (NOT brute force - typos etc) ---
scatter_ts = start + timedelta(hours=2)
for _ in range(4):
    scatter_ts += timedelta(minutes=random.randint(20, 120))
    lines.append(sshd_line(scatter_ts, "fail", random.choice(USERS), random.choice(NORMAL_IPS)))

# --- 3. Brute-force burst: attacker hammers root/admin from one IP ---
burst_start = start + timedelta(hours=5, minutes=10)
ts = burst_start
for i in range(40):
    ts += timedelta(seconds=random.randint(2, 6))
    user = random.choice(["root", "admin", "administrator", "test", "oracle", "postgres"])
    lines.append(sshd_line(ts, "invalid" if user not in USERS else "fail", user, ATTACKER_IP))
# attacker finally guesses right - the dangerous part: brute force THEN success
ts += timedelta(seconds=4)
lines.append(sshd_line(ts, "success", "root", ATTACKER_IP))

# --- 4. Second, slower brute-force burst from a different IP (still over threshold) ---
burst2_start = start + timedelta(hours=9, minutes=0)
ts = burst2_start
for i in range(15):
    ts += timedelta(seconds=random.randint(3, 10))
    lines.append(sshd_line(ts, "fail", "svc-backup", SECOND_ATTACKER_IP))

# --- 5. "Impossible travel" style: same legit user, two far-apart IPs, minutes apart ---
travel_ts = start + timedelta(hours=11)
lines.append(sshd_line(travel_ts, "success", "jsmith", "192.168.1.44"))
lines.append(sshd_line(travel_ts + timedelta(minutes=4), "success", "jsmith", "203.0.113.55"))

# sort all lines chronologically (they were appended in blocks, need real order)
def parse_key(line):
    return datetime.strptime(line[:15], "%b %d %H:%M:%S")

lines.sort(key=parse_key)

with open("data/auth.log", "w") as f:
    f.write("\n".join(lines) + "\n")

print(f"Wrote {len(lines)} log lines to data/auth.log")
