"""Synthetic SOC log simulator.

Simulates a 50-person company for 7 days: VPN / SSO / SSH logins, sudo usage, service accounts,
internet background noise and firewall traffic -- then injects six labelled attack scenarios.
Writes raw syslog-style files (auth.log, firewall.log), a GeoIP-like table (geoip.csv) and
ground_truth.json (scenario -> raw-line origins). Deterministic for a given seed.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

START = datetime(2026, 11, 2, tzinfo=timezone.utc)  # Monday
DAYS = 7

FIRST_NAMES = [
    "alice", "bob", "priya", "rahul", "neha", "arjun", "kavya", "vikram", "sneha", "rohan",
    "ananya", "karan", "meera", "aditya", "pooja", "siddharth", "divya", "nikhil", "isha", "manish",
    "tanvi", "varun", "shreya", "amit", "ritika", "harsh", "nisha", "kunal", "aarti", "deepak",
    "john", "emma", "liam", "olivia", "noah", "sophia", "james", "mia", "lucas", "ava",
    "ethan", "chloe", "mason", "zoe", "leo", "grace", "omar", "fatima", "chen", "yuki",
]
SERVICE_ACCOUNTS = ["svc_backup", "svc_ci", "svc_monitor"]
COUNTRY_WEIGHTS = {"IN": 0.70, "US": 0.15, "GB": 0.10, "DE": 0.05}
BENIGN_SUDO = [
    "/usr/bin/systemctl restart nginx", "/usr/bin/apt update", "/usr/bin/journalctl -u app",
    "/usr/bin/docker ps", "/usr/bin/systemctl status postgresql", "/usr/bin/tail -n 100 /var/log/app.log",
]
SCANNER_USERS = ["admin", "test", "oracle", "ubuntu", "pi", "guest", "postgres", "user", "ftp", "support"]
COMMON_PORTS = [22, 23, 80, 443, 445, 3389, 8080, 3306, 5432, 6379, 21, 25, 5900, 8443]

# Attack infrastructure (kept out of the benign pools)
ATTACKER = {
    "S1": ("203.0.113.45", "RU"),
    "S2": ("198.51.100.77", "CN"),
    "S3": ("198.51.100.23", "BR"),
    "S4": ("192.0.2.77", "KP"),
    "S5": ("203.0.113.200", "NL"),
    "S6": ("198.51.100.200", "HK"),
}


@dataclass
class User:
    name: str
    role: str  # staff | dev | admin
    country: str
    home_ips: list[str]
    ssh: bool


@dataclass(order=True)
class Event:
    ts: datetime
    file: str = field(compare=False)
    host: str = field(compare=False)
    prog: str = field(compare=False)
    msg: str = field(compare=False)
    scenario: str | None = field(default=None, compare=False)


class Sim:
    def __init__(self, seed: int = 42):
        self.r = random.Random(seed)
        self.events: list[Event] = []
        self.geo: dict[str, str] = {}
        reserved = {ip for ip, _ in ATTACKER.values()}
        pool = [f"{p}.{i}" for p in ("192.0.2", "198.51.100", "203.0.113") for i in range(1, 255)]
        self.public_pool = [ip for ip in pool if ip not in reserved]
        self.r.shuffle(self.public_pool)
        for ip, cc in ATTACKER.values():
            self.geo[ip] = cc
        self._next = 0
        # internet background noise sources (scanners, bots) come from the tail of the pool
        self.noise_ips = self.public_pool[-200:]
        for ip in self.noise_ips:
            self.geo[ip] = self.r.choice(["US", "CN", "BR", "VN", "FR", "IR", "IN", "RU", "DE"])
        self.public_pool = self.public_pool[:-200]
        self.users = self._make_users()
        # popular external destinations for outbound traffic (CDNs, SaaS, DNS)
        self.destinations = [self._alloc(self.r.choice(["US", "US", "DE", "IE", "SG"])) for _ in range(25)]
        self.internal_hosts = [f"10.0.0.{i}" for i in range(10, 41)]

    # ---------- helpers ----------
    def _alloc(self, country: str) -> str:
        ip = self.public_pool[self._next]
        self._next += 1
        self.geo[ip] = country
        return ip

    def _make_users(self) -> list[User]:
        users = []
        for i, name in enumerate(FIRST_NAMES):
            role = "admin" if i in (3, 30, 12, 45) else ("dev" if i % 3 == 0 or i in (1, 4) else "staff")
            cc = self.r.choices(list(COUNTRY_WEIGHTS), weights=list(COUNTRY_WEIGHTS.values()))[0]
            if name in ("alice", "bob", "rahul", "priya", "neha"):
                cc = "IN"
            ips = [self._alloc(cc) for _ in range(self.r.choice([1, 1, 2]))]
            users.append(User(name, role, cc, ips, ssh=role in ("dev", "admin")))
        return users

    def user(self, name: str) -> User:
        return next(u for u in self.users if u.name == name)

    def add(self, ts, file, host, prog, msg, scenario=None):
        self.events.append(Event(ts, file, host, prog, msg, scenario))

    def pid(self) -> int:
        return self.r.randint(1000, 65000)

    def port(self) -> int:
        return self.r.randint(32768, 65000)

    # ---------- login primitives ----------
    def vpn_login(self, ts, user, ip, ok=True, scenario=None):
        status = "peer authentication succeeded" if ok else "AUTH_FAILED"
        self.add(ts, "auth", "vpn-gw-01", "openvpn[812]", f"{user}/{ip}:{self.port()} {status}", scenario)

    def sso_login(self, ts, user, ip, ok=True, app="mail", scenario=None):
        msg = f"login success user={user} src={ip} app={app}" if ok else f"login failure user={user} src={ip} reason=bad_password"
        self.add(ts, "auth", "sso-portal", f"sso[{self.pid()}]", msg, scenario)

    def ssh_login(self, ts, user, ip, ok=True, invalid=False, key=False, scenario=None):
        if ok:
            how = "publickey" if key else "password"
            msg = f"Accepted {how} for {user} from {ip} port {self.port()} ssh2"
        else:
            msg = f"Failed password for {'invalid user ' if invalid else ''}{user} from {ip} port {self.port()} ssh2"
        self.add(ts, "auth", "ssh-bastion", f"sshd[{self.pid()}]", msg, scenario)

    def sudo(self, ts, user, cmd, scenario=None):
        self.add(ts, "auth", "ssh-bastion", "sudo", f"{user} : TTY=pts/{self.r.randint(0, 4)} ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}", scenario)

    def fw(self, ts, allow, src, dst, dport, proto="TCP", nbytes=None, outbound=False, scenario=None):
        tag = "FW-ACCEPT" if allow else "FW-DROP"
        io = "IN= OUT=eth0" if outbound else "IN=eth0 OUT="
        b = nbytes if nbytes is not None else self.r.randint(40, 1500)
        self.add(ts, "firewall", "fw-edge-01", "kernel",
                 f"[{tag}] {io} SRC={src} DST={dst} PROTO={proto} SPT={self.port()} DPT={dport} BYTES={b}", scenario)

    def maybe_typo(self, ts, fn, *args, **kw):
        """4% of logins are preceded by 1-2 mistyped passwords."""
        if self.r.random() < 0.04:
            for k in range(self.r.choice([1, 2])):
                fn(ts - timedelta(seconds=self.r.randint(5, 40) * (k + 1)), *args, ok=False, **kw)

    # ---------- benign behaviour ----------
    def benign(self):
        travel = {("priya", 3), ("priya", 4)}  # legit business trip to GB on Thu/Fri
        travel_ip = self._alloc("GB")
        for day in range(DAYS):
            d0 = START + timedelta(days=day)
            weekend = d0.weekday() >= 5
            for u in self.users:
                if self.r.random() > (0.12 if weekend else 0.92):
                    continue
                ip = travel_ip if (u.name, day) in travel else self.r.choice(u.home_ips)
                start = d0 + timedelta(minutes=max(360, self.r.gauss(9.25 * 60, 40)))
                end = start + timedelta(hours=self.r.uniform(6.5, 9.5) if not weekend else self.r.uniform(0.5, 2))
                span = (end - start).total_seconds()
                self.maybe_typo(start, self.vpn_login, u.name, ip)
                self.vpn_login(start, u.name, ip)
                for _ in range(self.r.randint(1, 4)):
                    t = start + timedelta(seconds=self.r.uniform(60, span))
                    self.maybe_typo(t, self.sso_login, u.name, ip)
                    self.sso_login(t, u.name, ip, app=self.r.choice(["mail", "hr", "wiki", "jira", "drive"]))
                if u.ssh:
                    for _ in range(self.r.randint(1, 4)):
                        t = start + timedelta(seconds=self.r.uniform(120, span))
                        self.maybe_typo(t, self.ssh_login, u.name, ip)
                        self.ssh_login(t, u.name, ip, key=self.r.random() < 0.5)
                        if u.role == "admin" and self.r.random() < 0.6:
                            self.sudo(t + timedelta(seconds=self.r.randint(20, 600)), u.name, self.r.choice(BENIGN_SUDO))
            # service accounts: nightly jobs from internal hosts (legit off-hours activity)
            for i, svc in enumerate(SERVICE_ACCOUNTS):
                t = d0 + timedelta(hours=2, minutes=5 + 17 * i, seconds=self.r.randint(0, 50))
                self.ssh_login(t, svc, f"10.0.1.{10 + i}", key=True)
                if svc == "svc_backup":
                    self.sudo(t + timedelta(seconds=30), svc, "/usr/bin/systemctl start backup.service")
            # internet background: opportunistic SSH guessing from random IPs (low and sparse)
            for _ in range(self.r.randint(20, 35)):
                ip = self.r.choice(self.noise_ips)
                t = d0 + timedelta(seconds=self.r.uniform(0, 86400))
                for k in range(self.r.randint(1, 3)):
                    self.ssh_login(t + timedelta(seconds=k * self.r.randint(2, 9)), self.r.choice(SCANNER_USERS), ip, ok=False, invalid=True)
            # firewall: inbound noise + outbound business traffic
            for hour in range(24):
                h0 = d0 + timedelta(hours=hour)
                for _ in range(self.r.randint(8, 18)):
                    src = self.r.choice(self.noise_ips)
                    self.fw(h0 + timedelta(seconds=self.r.uniform(0, 3600)), False, src, self.r.choice(["10.0.0.2", "10.0.0.3", "10.0.0.5"]), self.r.choice(COMMON_PORTS))
                busy = 9 <= hour < 19 and not weekend
                for _ in range(self.r.randint(35, 60) if busy else self.r.randint(4, 10)):
                    dport = self.r.choices([443, 80, 53], weights=[0.8, 0.1, 0.1])[0]
                    self.fw(h0 + timedelta(seconds=self.r.uniform(0, 3600)), True, self.r.choice(self.internal_hosts),
                            self.r.choice(self.destinations), dport, proto="UDP" if dport == 53 else "TCP",
                            nbytes=int(self.r.lognormvariate(11, 1.6)), outbound=True)

    # ---------- attacks ----------
    def attacks(self):
        # S1: SSH brute force against alice, ending in a successful login (account compromised)
        ip, _ = ATTACKER["S1"]
        t = START + timedelta(days=1, hours=2, minutes=10)
        for _ in range(148):
            t += timedelta(seconds=self.r.uniform(2, 5))
            self.ssh_login(t, "alice", ip, ok=False, scenario="S1")
        self.ssh_login(t + timedelta(seconds=4), "alice", ip, ok=True, scenario="S1")

        # S2: password spray on SSO: 40 users x 1-2 attempts, low and slow; one account falls
        ip, _ = ATTACKER["S2"]
        t = START + timedelta(days=2, hours=14)
        victims = self.r.sample([u.name for u in self.users], 40)
        for v in victims:
            for _ in range(self.r.choice([1, 1, 2])):
                t += timedelta(seconds=self.r.uniform(15, 40))
                self.sso_login(t, v, ip, ok=False, scenario="S2")
        self.sso_login(t + timedelta(seconds=30), "neha", ip, ok=True, app="drive", scenario="S2")

        # S3: impossible travel: bob logs in from India, then from Brazil 25 minutes later
        bob = self.user("bob")
        t = START + timedelta(days=3, hours=10, minutes=40)
        self.vpn_login(t, "bob", bob.home_ips[0], scenario="S3")
        self.vpn_login(t + timedelta(minutes=25), "bob", ATTACKER["S3"][0], scenario="S3")
        self.sso_login(t + timedelta(minutes=27), "bob", ATTACKER["S3"][0], app="drive", scenario="S3")

        # S4: port scan from one IP across 300+ ports on exposed hosts, in ~2 minutes
        ip, _ = ATTACKER["S4"]
        t = START + timedelta(days=4, hours=14, minutes=20)
        ports = sorted(self.r.sample(range(1, 10000), 320) + [22, 443, 1194])
        for p in ports:
            t += timedelta(milliseconds=self.r.randint(150, 450))
            allow = p in (22, 443, 1194)
            self.fw(t, allow, ip, self.r.choice(["10.0.0.2", "10.0.0.5"]), p, nbytes=60, scenario="S4")

        # S5: off-hours privilege escalation: rahul logs in at 03:12 Saturday from a new foreign IP
        ip, _ = ATTACKER["S5"]
        t = START + timedelta(days=5, hours=3, minutes=12)
        self.ssh_login(t, "rahul", ip, ok=True, scenario="S5")
        self.sudo(t + timedelta(minutes=2), "rahul", "/bin/su -", scenario="S5")
        self.sudo(t + timedelta(minutes=4), "rahul", "/usr/bin/cat /etc/shadow", scenario="S5")
        self.sudo(t + timedelta(minutes=6), "rahul", "/usr/sbin/useradd -m -G sudo backupadm", scenario="S5")

        # S6: data exfiltration: ~2.4 GB from an internal host to a never-seen external IP, Sunday night
        ip, _ = ATTACKER["S6"]
        t = START + timedelta(days=6, hours=22, minutes=40)
        for _ in range(24):
            t += timedelta(seconds=self.r.uniform(30, 70))
            self.fw(t, True, "10.0.0.14", ip, 443, nbytes=self.r.randint(95_000_000, 105_000_000), outbound=True, scenario="S6")

    # ---------- output ----------
    def write(self, out_dir: Path) -> dict:
        out_dir.mkdir(parents=True, exist_ok=True)
        files = {"auth": [], "firewall": []}
        for e in sorted(self.events):
            files[e.file].append(e)
        origins: dict[str, list[str]] = {}
        for fname, evs in files.items():
            with open(out_dir / f"{fname}.log", "w") as f:
                for i, e in enumerate(evs, start=1):
                    ts = e.ts.strftime("%Y-%m-%dT%H:%M:%SZ")
                    f.write(f"{ts} {e.host} {e.prog}: {e.msg}\n")
                    if e.scenario:
                        origins.setdefault(e.scenario, []).append(f"{fname}.log:{i:06d}")
        with open(out_dir / "geoip.csv", "w") as f:
            f.write("ip,country\n")
            for ip, cc in sorted(self.geo.items()):
                f.write(f"{ip},{cc}\n")
        scen = [
            ("S1", "brute_force", "SSH brute force against alice ending in a successful login", ["alice"]),
            ("S2", "password_spray", "Password spray against 40 SSO accounts; neha's account compromised", ["neha"]),
            ("S3", "impossible_travel", "bob logs in from India then Brazil 25 minutes later", ["bob"]),
            ("S4", "port_scan", "Port scan of 320+ ports against the VPN gateway and SSH bastion", []),
            ("S5", "privilege_escalation", "rahul logs in at 03:12 from a new foreign IP and escalates to root", ["rahul"]),
            ("S6", "data_exfiltration", "~2.4 GB sent from 10.0.0.14 to a never-seen external IP", []),
        ]
        gt = {"scenarios": []}
        for sid, typ, desc, users in scen:
            evs = [e for e in self.events if e.scenario == sid]
            gt["scenarios"].append({
                "scenario_id": sid, "type": typ, "description": desc,
                "attacker_ip": ATTACKER[sid][0], "attacker_country": ATTACKER[sid][1],
                "target_users": users,
                "ts_start": min(e.ts for e in evs).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "ts_end": max(e.ts for e in evs).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "origins": origins.get(sid, []),
            })
        (out_dir / "ground_truth.json").write_text(json.dumps(gt, indent=2))
        return {"events": len(self.events), "auth": len(files["auth"]), "firewall": len(files["firewall"]),
                "attack_events": sum(len(s["origins"]) for s in gt["scenarios"])}


def generate(out_dir: Path, seed: int = 42) -> dict:
    sim = Sim(seed)
    sim.benign()
    sim.attacks()
    return sim.write(out_dir)


if __name__ == "__main__":
    from trustlog.config import RAW_DIR
    print(generate(RAW_DIR))
