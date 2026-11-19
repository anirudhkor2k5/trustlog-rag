//! Raw log parsing -> normalized `Record`s.
//!
//! Supported line formats:
//!   * RFC 3339 syslog:  `2026-11-03T02:14:07Z host prog[pid]: message`   (synthetic generator, modern rsyslog)
//!   * BSD syslog:       `Dec 10 06:55:46 host prog[pid]: message`        (classic /var/log/auth.log, LogHub)
//!     BSD lines carry no year; it is taken from `meta.json` {"syslog_year": 2005} in the raw dir (default 2026).
//!
//! Supported programs: sshd (incl. pam_unix, invalid users, reverse-DNS break-in warnings, disconnects),
//! sudo, su, openvpn, sso, ftpd, klogind, and iptables-style firewall lines. Anything else is kept as
//! event_type "other" so no evidence is silently dropped.

use anyhow::{Context, Result};
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::model::Record;

pub struct Parser {
    rfc_line: Regex,
    bsd_line: Regex,
    rfc_any: Regex,
    bsd_any: Regex,
    ssh_fail: Regex,
    ssh_ok: Regex,
    ssh_invalid: Regex,
    ssh_breakin: Regex,
    ssh_disconnect: Regex,
    ssh_too_many: Regex,
    pam_fail: Regex,
    session_open: Regex,
    sudo: Regex,
    vpn: Regex,
    sso: Regex,
    ftp: Regex,
    fw: Regex,
    kv: Regex,
    geo: HashMap<String, String>,
    year: i32,
}

fn host_ip(host: &str) -> Option<&'static str> {
    match host {
        "ssh-bastion" => Some("10.0.0.5"),
        "vpn-gw-01" => Some("10.0.0.2"),
        "sso-portal" => Some("10.0.0.3"),
        _ => None,
    }
}

const SENSITIVE_CMDS: [&str; 6] = ["/bin/su", "/etc/shadow", "/bin/bash", "useradd", "passwd", "visudo"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

impl Parser {
    pub fn new(geo: HashMap<String, String>, year: i32) -> Self {
        Parser {
            rfc_line: Regex::new(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) (\S+) ([^\s:\[]+)(?:\[\d+\])?: ?(.*)$").unwrap(),
            bsd_line: Regex::new(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d:\d\d:\d\d) (\S+) ([^\s:\[]+)(?:\[\d+\])?: ?(.*)$").unwrap(),
            rfc_any: Regex::new(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) (\S+) (.*)$").unwrap(),
            bsd_any: Regex::new(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d:\d\d:\d\d) (\S+) (.*)$").unwrap(),
            ssh_fail: Regex::new(
                r"Failed (?:password|none|publickey|keyboard-interactive/pam) for (invalid user )?(\S*) from (\S+) port (\d+)",
            )
            .unwrap(),
            ssh_ok: Regex::new(r"^Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+) port (\d+)").unwrap(),
            ssh_invalid: Regex::new(r"^Invalid user (\S*) from (\S+)").unwrap(),
            ssh_breakin: Regex::new(r"reverse mapping checking getaddrinfo for (\S+) \[([\d.]+)\] failed - POSSIBLE BREAK-IN ATTEMPT").unwrap(),
            ssh_disconnect: Regex::new(
                r"(?:Received disconnect from|Connection closed by|Did not receive identification string from|Disconnected from) ([\d.]+)",
            )
            .unwrap(),
            ssh_too_many: Regex::new(r"Too many authentication failures for (\S+)").unwrap(),
            pam_fail: Regex::new(r"authentication failures?;.*?rhost=(\S*)(?:\s+user=(\S+))?").unwrap(),
            session_open: Regex::new(r"session opened for user (\S+) by").unwrap(),
            sudo: Regex::new(r"^(\S+) : TTY=\S+ ; PWD=\S+ ; USER=(\S+) ; COMMAND=(.*)$").unwrap(),
            vpn: Regex::new(r"^(\S+)/([\d.]+):(\d+) (peer authentication succeeded|AUTH_FAILED)").unwrap(),
            sso: Regex::new(r"^login (success|failure) user=(\S+) src=(\S+)").unwrap(),
            ftp: Regex::new(r"connection from ([\d.]+)").unwrap(),
            fw: Regex::new(r"^\[FW-(DROP|ACCEPT)\] (.*)$").unwrap(),
            kv: Regex::new(r"([A-Z]+)=(\S*)").unwrap(),
            geo,
            year,
        }
    }

    fn country(&self, ip: &str) -> String {
        if ip.starts_with("10.") || ip.starts_with("192.168.") || ip.starts_with("127.") {
            "LAN".to_string()
        } else {
            self.geo.get(ip).cloned().unwrap_or_else(|| "??".to_string())
        }
    }

    /// Returns (rfc3339 ts, host, program, message)
    fn split_line(&self, raw: &str) -> Option<(String, String, String, String)> {
        if let Some(c) = self.rfc_line.captures(raw) {
            chrono::DateTime::parse_from_rfc3339(&c[1]).ok()?;
            return Some((c[1].to_string(), c[2].to_string(), c[3].to_string(), c[4].trim_end().to_string()));
        }
        if let Some(c) = self.rfc_any.captures(raw) {
            chrono::DateTime::parse_from_rfc3339(&c[1]).ok()?;
            return Some((c[1].to_string(), c[2].to_string(), "-".into(), c[3].trim_end().to_string()));
        }
        let bsd_ts = |mon: &str, day: &str, time: &str| -> Option<String> {
            let month = MONTHS.iter().position(|m| *m == mon)? + 1;
            let day: u32 = day.parse().ok()?;
            let ts = format!("{:04}-{:02}-{:02}T{}Z", self.year, month, day, time);
            chrono::DateTime::parse_from_rfc3339(&ts).ok()?;
            Some(ts)
        };
        if let Some(c) = self.bsd_line.captures(raw) {
            let ts = bsd_ts(&c[1], &c[2], &c[3])?;
            return Some((ts, c[4].to_string(), c[5].to_string(), c[6].trim_end().to_string()));
        }
        // timestamp + host recognised but no "prog:" prefix (e.g. "syslogd 1.4.1: restart."): keep the whole line
        let c = self.bsd_any.captures(raw)?;
        let ts = bsd_ts(&c[1], &c[2], &c[3])?;
        Some((ts, c[4].to_string(), "-".into(), c[5].trim_end().to_string()))
    }

    fn fail(r: &mut Record, user: Option<String>, ip: Option<String>, severity: &str) {
        r.event_type = "login_failure".into();
        r.action = Some("failure".into());
        r.severity = severity.into();
        r.user = user.filter(|u| !u.is_empty());
        r.src_ip = ip.filter(|i| !i.is_empty());
    }

    pub fn parse_line(&self, raw: &str, source: &str, origin: String) -> Option<Record> {
        let (ts, host, prog, msg) = self.split_line(raw)?;
        // "sshd(pam_unix)" -> base "sshd", sub "pam_unix"
        let base = prog.split('(').next().unwrap_or(&prog).to_string();

        let mut r = Record {
            record_id: String::new(),
            batch_id: 0,
            seq: 0,
            ts,
            source: source.to_string(),
            host: host.clone(),
            event_type: "other".into(),
            action: None,
            severity: "info".into(),
            user: None,
            src_ip: None,
            src_country: None,
            dst_ip: host_ip(&host).map(String::from),
            dst_country: host_ip(&host).map(|_| "LAN".to_string()),
            dst_port: None,
            protocol: None,
            bytes_out: None,
            origin,
            message: msg.clone(),
        };

        match base.as_str() {
            "sshd" => {
                r.protocol = Some("ssh".into());
                r.dst_port = Some(22);
                if let Some(c) = self.ssh_fail.captures(&msg) {
                    let sev = if c.get(1).is_some() { "medium" } else { "low" };
                    Self::fail(&mut r, Some(c[2].to_string()), Some(c[3].to_string()), sev);
                } else if let Some(c) = self.ssh_ok.captures(&msg) {
                    r.event_type = "login_success".into();
                    r.action = Some("success".into());
                    r.user = Some(c[1].to_string());
                    r.src_ip = Some(c[2].to_string());
                } else if let Some(c) = self.ssh_invalid.captures(&msg) {
                    r.event_type = "invalid_user".into();
                    r.action = Some("failure".into());
                    r.severity = "medium".into();
                    r.user = Some(c[1].to_string()).filter(|u| !u.is_empty());
                    r.src_ip = Some(c[2].to_string());
                } else if let Some(c) = self.ssh_breakin.captures(&msg) {
                    r.event_type = "breakin_warning".into();
                    r.severity = "medium".into();
                    r.src_ip = Some(c[2].to_string());
                } else if let Some(c) = self.pam_fail.captures(&msg) {
                    r.event_type = "auth_failure".into();
                    r.action = Some("failure".into());
                    r.severity = "low".into();
                    r.src_ip = Some(c[1].to_string()).filter(|s| !s.is_empty());
                    r.user = c.get(2).map(|u| u.as_str().to_string());
                } else if let Some(c) = self.ssh_too_many.captures(&msg) {
                    r.event_type = "too_many_failures".into();
                    r.action = Some("failure".into());
                    r.severity = "medium".into();
                    r.user = Some(c[1].to_string());
                } else if let Some(c) = self.session_open.captures(&msg) {
                    r.event_type = "session_open".into();
                    r.user = Some(c[1].to_string());
                } else if let Some(c) = self.ssh_disconnect.captures(&msg) {
                    r.event_type = "disconnect".into();
                    r.src_ip = Some(c[1].to_string());
                }
            }
            "sudo" => {
                if let Some(c) = self.sudo.captures(&msg) {
                    r.event_type = "sudo".into();
                    r.action = Some("success".into());
                    r.user = Some(c[1].to_string());
                    let target = c[2].to_string();
                    let cmd = c[3].to_string();
                    r.severity = if target == "root" && SENSITIVE_CMDS.iter().any(|s| cmd.contains(s)) {
                        "high".into()
                    } else {
                        "medium".into()
                    };
                }
            }
            "su" => {
                if let Some(c) = self.session_open.captures(&msg) {
                    r.event_type = "su_session".into();
                    r.action = Some("success".into());
                    r.user = Some(c[1].to_string());
                    r.severity = if &c[1] == "root" { "medium".into() } else { "info".into() };
                }
            }
            "klogind" | "login" => {
                if msg.contains("authentication failed") || msg.contains("FAILED LOGIN") {
                    Self::fail(&mut r, None, None, "low");
                }
            }
            "ftpd" => {
                r.protocol = Some("ftp".into());
                r.dst_port = Some(21);
                if let Some(c) = self.ftp.captures(&msg) {
                    r.event_type = "ftp_connection".into();
                    r.src_ip = Some(c[1].to_string());
                }
            }
            "openvpn" => {
                r.protocol = Some("openvpn".into());
                r.dst_port = Some(1194);
                if let Some(c) = self.vpn.captures(&msg) {
                    r.user = Some(c[1].to_string());
                    r.src_ip = Some(c[2].to_string());
                    if &c[4] == "AUTH_FAILED" {
                        r.event_type = "login_failure".into();
                        r.action = Some("failure".into());
                        r.severity = "low".into();
                    } else {
                        r.event_type = "login_success".into();
                        r.action = Some("success".into());
                    }
                }
            }
            "sso" => {
                r.protocol = Some("https".into());
                r.dst_port = Some(443);
                if let Some(c) = self.sso.captures(&msg) {
                    r.user = Some(c[2].to_string());
                    r.src_ip = Some(c[3].to_string());
                    if &c[1] == "failure" {
                        r.event_type = "login_failure".into();
                        r.action = Some("failure".into());
                        r.severity = "low".into();
                    } else {
                        r.event_type = "login_success".into();
                        r.action = Some("success".into());
                    }
                }
            }
            "kernel" => {
                if let Some(c) = self.fw.captures(&msg) {
                    let allow = &c[1] == "ACCEPT";
                    let kv: HashMap<String, String> = self
                        .kv
                        .captures_iter(&c[2])
                        .map(|m| (m[1].to_string(), m[2].to_string()))
                        .collect();
                    r.event_type = if allow { "conn_allow".into() } else { "conn_deny".into() };
                    r.action = Some(if allow { "allow".into() } else { "deny".into() });
                    r.src_ip = kv.get("SRC").cloned();
                    r.dst_ip = kv.get("DST").cloned();
                    r.dst_country = r.dst_ip.as_deref().map(|ip| self.country(ip));
                    r.dst_port = kv.get("DPT").and_then(|v| v.parse().ok());
                    r.protocol = kv.get("PROTO").map(|p| p.to_lowercase());
                    r.bytes_out = kv.get("BYTES").and_then(|v| v.parse().ok());
                    r.severity = if !allow {
                        "low".into()
                    } else if r.bytes_out.unwrap_or(0) > 500_000_000 {
                        "medium".into()
                    } else {
                        "info".into()
                    };
                }
            }
            _ => {}
        }
        r.src_country = r.src_ip.as_deref().map(|ip| self.country(ip));
        Some(r)
    }
}

pub fn load_geo(path: &Path) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if let Ok(s) = fs::read_to_string(path) {
        for line in s.lines().skip(1) {
            let mut it = line.split(',');
            if let (Some(ip), Some(cc)) = (it.next(), it.next()) {
                m.insert(ip.trim().to_string(), cc.trim().to_string());
            }
        }
    }
    m
}

fn syslog_year(raw_dir: &Path) -> i32 {
    fs::read_to_string(raw_dir.join("meta.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("syslog_year").and_then(|y| y.as_i64()))
        .map(|y| y as i32)
        .unwrap_or(2026)
}

/// Parse a single log file (used for live appends). Origins are tagged with the append time so they stay unique.
pub fn parse_file(path: &Path, raw_dir: &Path) -> Result<Vec<Record>> {
    let parser = Parser::new(load_geo(&raw_dir.join("geoip.csv")), syslog_year(raw_dir));
    let file = path.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| "append.log".into());
    let source = if file.contains("firewall") { "firewall" } else { "auth" };
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3f");
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    let mut out: Vec<Record> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .filter_map(|(i, l)| parser.parse_line(l, source, format!("{file}@{stamp}:{:06}", i + 1)))
        .collect();
    out.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.origin.cmp(&b.origin)));
    Ok(out)
}

/// `meta.json` {"expected_countries": ["IN", ...]} -> Some(list); absent -> None (use the default policy).
pub fn meta_expected_countries(raw_dir: &Path) -> Option<Vec<String>> {
    let s = fs::read_to_string(raw_dir.join("meta.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&s).ok()?;
    let arr = v.get("expected_countries")?.as_array()?;
    Some(arr.iter().filter_map(|x| x.as_str().map(String::from)).collect())
}

/// Parse every `*.log` file in `raw_dir` (files with "firewall" in the name are source=firewall,
/// everything else source=auth) and return records sorted by (ts, origin).
pub fn parse_dir(raw_dir: &Path) -> Result<Vec<Record>> {
    Ok(parse_dir_counted(raw_dir)?.0)
}

/// Like `parse_dir`, also returning the number of non-empty lines that could not be parsed at all.
pub fn parse_dir_counted(raw_dir: &Path) -> Result<(Vec<Record>, usize)> {
    let mut skipped = 0usize;
    let parser = Parser::new(load_geo(&raw_dir.join("geoip.csv")), syslog_year(raw_dir));
    let mut files: Vec<_> = fs::read_dir(raw_dir)
        .with_context(|| format!("reading {}", raw_dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let file = path.file_name().unwrap().to_string_lossy().to_string();
        let source = if file.contains("firewall") { "firewall" } else { "auth" };
        let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            match parser.parse_line(line, source, format!("{file}:{:06}", i + 1)) {
                Some(r) => out.push(r),
                None => skipped += 1,
            }
        }
    }
    out.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.origin.cmp(&b.origin)));
    Ok((out, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> Parser {
        let mut geo = HashMap::new();
        geo.insert("203.0.113.45".to_string(), "RU".to_string());
        Parser::new(geo, 2015)
    }

    #[test]
    fn parses_ssh_failure() {
        let r = p()
            .parse_line(
                "2026-11-03T02:14:07Z ssh-bastion sshd[24211]: Failed password for alice from 203.0.113.45 port 51122 ssh2",
                "auth",
                "auth.log:000001".into(),
            )
            .unwrap();
        assert_eq!(r.event_type, "login_failure");
        assert_eq!(r.user.as_deref(), Some("alice"));
        assert_eq!(r.src_country.as_deref(), Some("RU"));
    }

    #[test]
    fn parses_firewall() {
        let r = p()
            .parse_line(
                "2026-11-03T02:14:07Z fw-edge-01 kernel: [FW-ACCEPT] IN= OUT=eth0 SRC=10.0.0.14 DST=198.51.100.200 PROTO=TCP SPT=40000 DPT=443 BYTES=104857600",
                "firewall",
                "firewall.log:000001".into(),
            )
            .unwrap();
        assert_eq!(r.event_type, "conn_allow");
        assert_eq!(r.dst_port, Some(443));
        assert_eq!(r.bytes_out, Some(104857600));
    }

    #[test]
    fn parses_real_bsd_syslog() {
        let pr = p();
        let r = pr
            .parse_line(
                "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for ns.marryaldkfaczcz.com [173.234.31.186] failed - POSSIBLE BREAK-IN ATTEMPT!",
                "auth",
                "a:1".into(),
            )
            .unwrap();
        assert_eq!(r.ts, "2015-12-10T06:55:46Z");
        assert_eq!(r.event_type, "breakin_warning");
        assert_eq!(r.src_ip.as_deref(), Some("173.234.31.186"));
        let r = pr
            .parse_line("Jun  9 06:06:20 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4  user=root", "auth", "a:2".into())
            .unwrap();
        assert_eq!(r.ts, "2015-06-09T06:06:20Z");
        assert_eq!(r.event_type, "auth_failure");
        assert_eq!(r.user.as_deref(), Some("root"));
        let r = pr
            .parse_line("Dec 10 09:32:20 LabSZ sshd[24680]: Failed password for invalid user test9 from 52.80.34.196 port 36060 ssh2", "auth", "a:3".into())
            .unwrap();
        assert_eq!((r.event_type.as_str(), r.user.as_deref()), ("login_failure", Some("test9")));
        let r = pr
            .parse_line("Jun 18 02:08:10 combo ftpd[31272]: connection from 222.33.90.199 () at Sat Jun 18 02:08:10 2005 ", "auth", "a:4".into())
            .unwrap();
        assert_eq!(r.event_type, "ftp_connection");
    }
}
