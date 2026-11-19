//! Chunk planning and rendering. Rust is the single source of truth for chunk text,
//! so the text that was hashed at sealing time is byte-identical to the text rebuilt at
//! verification time and to the text the LLM finally sees.

use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use crate::model::Record;

pub const CHUNK_SIZE: usize = 20;
pub const CHUNK_KIND: &str = "window";

pub struct ChunkPlan {
    pub chunk_id: String,
    pub chunk_idx: i64,
    pub source: String,
    pub record_ids: Vec<String>,
    pub ts_start: String,
    pub ts_end: String,
}

pub fn chunk_id(batch_id: i64, idx: i64) -> String {
    format!("B{batch_id:04}-C{idx:02}")
}

/// Split a batch (records sorted by seq) into windows of CHUNK_SIZE records per source.
pub fn plan_chunks(batch_id: i64, records: &[Record]) -> Vec<ChunkPlan> {
    let mut by_source: BTreeMap<&str, Vec<&Record>> = BTreeMap::new();
    for r in records {
        by_source.entry(r.source.as_str()).or_default().push(r);
    }
    let mut out = Vec::new();
    let mut idx = 0i64;
    for (source, recs) in by_source {
        for window in recs.chunks(CHUNK_SIZE) {
            out.push(ChunkPlan {
                chunk_id: chunk_id(batch_id, idx),
                chunk_idx: idx,
                source: source.to_string(),
                record_ids: window.iter().map(|r| r.record_id.clone()).collect(),
                ts_start: window.first().unwrap().ts.clone(),
                ts_end: window.last().unwrap().ts.clone(),
            });
            idx += 1;
        }
    }
    out
}

fn top_counts<'a>(items: impl Iterator<Item = String>, limit: usize) -> String {
    let mut m: HashMap<String, usize> = HashMap::new();
    for i in items {
        *m.entry(i).or_default() += 1;
    }
    let mut v: Vec<(String, usize)> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let total = v.len();
    let mut s = v.iter().take(limit).map(|(k, c)| format!("{k}({c})")).collect::<Vec<_>>().join(", ");
    if total > limit {
        s.push_str(&format!(", +{} more", total - limit));
    }
    s
}

/// Detection policy that shapes the rendered (and therefore hashed) chunk text. It is stored in the ledger
/// database at sealing time, so changing it later changes every re-rendered chunk hash and is detected.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Countries the organisation expects logins from. Empty = geo-policy signal disabled.
    pub expected_countries: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy { expected_countries: ["IN", "US", "GB", "DE", "LAN"].iter().map(|s| s.to_string()).collect() }
    }
}

impl Policy {
    pub fn hash(&self) -> String {
        let mut cc = self.expected_countries.clone();
        cc.sort();
        let v = serde_json::json!({ "expected_countries": cc });
        crate::canonical::to_hex(&crate::canonical::sha256(&crate::canonical::canonical_bytes(&v)))
    }

    pub fn load(conn: &rusqlite::Connection) -> Policy {
        match crate::db::get_policy(conn, "expected_countries") {
            Some(v) => Policy { expected_countries: v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect() },
            None => Policy::default(),
        }
    }
}

fn cc(r: &Record) -> &str {
    r.src_country.as_deref().unwrap_or("??")
}

/// "1.2.3.4/RU", or just "1.2.3.4" when the country is unknown.
fn ip_cc(ip: &str, country: Option<&str>) -> String {
    match country {
        Some(c) if c != "??" => format!("{ip}/{c}"),
        _ => ip.to_string(),
    }
}

/// Deterministic, window-local detection signals (SIEM-style enrichment). They are part of the
/// rendered chunk text, so they are hashed, sealed and re-derived during verification.
pub fn signals(records: &[&Record], policy: &Policy) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut fail_pair: BTreeMap<(String, String), (usize, String)> = BTreeMap::new();
    let mut src_users: BTreeMap<String, (std::collections::BTreeSet<String>, String)> = BTreeMap::new();
    let mut src_ports: BTreeMap<String, (std::collections::BTreeSet<i64>, String)> = BTreeMap::new();
    let mut egress: BTreeMap<(String, String), (i64, String)> = BTreeMap::new();
    let mut user_cc: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    let mut fail_by_src: BTreeMap<String, usize> = BTreeMap::new();
    let mut breakin: BTreeMap<String, usize> = BTreeMap::new();
    let mut ftp: BTreeMap<String, usize> = BTreeMap::new();
    for r in records {
        let (user, ip) = (r.user.clone().unwrap_or_default(), r.src_ip.clone().unwrap_or_default());
        match r.event_type.as_str() {
            "login_failure" | "auth_failure" | "invalid_user" => {
                if r.event_type == "login_failure" {
                    let e = fail_pair.entry((user.clone(), ip.clone())).or_insert((0, cc(r).to_string()));
                    e.0 += 1;
                }
                if !ip.is_empty() {
                    let s = src_users.entry(ip.clone()).or_insert((Default::default(), cc(r).to_string()));
                    if !user.is_empty() {
                        s.0.insert(user.clone());
                    }
                    *fail_by_src.entry(ip.clone()).or_insert(0) += 1;
                }
            }
            "breakin_warning" => {
                *breakin.entry(ip.clone()).or_insert(0) += 1;
            }
            "ftp_connection" => {
                *ftp.entry(ip.clone()).or_insert(0) += 1;
            }
            "login_success" => {
                user_cc.entry(user.clone()).or_default().insert(cc(r).to_string());
            }
            "conn_deny" | "conn_allow" => {
                if let Some(p) = r.dst_port {
                    let e = src_ports.entry(ip.clone()).or_insert((Default::default(), cc(r).to_string()));
                    e.0.insert(p);
                }
                if r.event_type == "conn_allow" {
                    if let (Some(b), Some(dst)) = (r.bytes_out, r.dst_ip.clone()) {
                        let e = egress
                            .entry((ip.clone(), dst))
                            .or_insert((0, r.dst_country.clone().unwrap_or_else(|| "??".into())));
                        e.0 += b;
                    }
                }
            }
            _ => {}
        }
    }
    for ((user, ip), (n, c)) in &fail_pair {
        if *n >= 5 {
            let success = records.iter().any(|r| {
                r.event_type == "login_success" && r.user.as_deref() == Some(user) && r.src_ip.as_deref() == Some(ip)
            });
            out.push(format!(
                "REPEATED LOGIN FAILURES: user {user} failed {n} times from {} (possible brute-force password guessing){}",
                ip_cc(ip, Some(c)),
                if success { "; then a SUCCESSFUL login from the same source (possible account compromise)" } else { "" }
            ));
        }
    }
    for (ip, n) in &fail_by_src {
        let named_pair = fail_pair.iter().any(|((_, i), (k, _))| i == ip && *k >= 5);
        if *n >= 8 && !named_pair {
            out.push(format!(
                "MANY AUTHENTICATION FAILURES FROM ONE SOURCE: {ip} caused {n} failed/invalid login events (possible brute force)"
            ));
        }
    }
    for (ip, n) in &breakin {
        out.push(format!(
            "REVERSE-DNS MISMATCH: sshd flagged {ip} as 'POSSIBLE BREAK-IN ATTEMPT' {n} time(s) (spoofed or suspicious host)"
        ));
    }
    for (ip, n) in &ftp {
        if *n >= 10 {
            out.push(format!("FTP CONNECTION BURST: {ip} opened {n} FTP connections in this window (possible scanning / brute force)"));
        }
    }
    for (ip, (users, c)) in &src_users {
        if users.len() >= 5 {
            out.push(format!(
                "ONE SOURCE, MANY ACCOUNTS: {} failed logins for {} different users (possible password spraying)",
                ip_cc(ip, Some(c)),
                users.len()
            ));
        }
    }
    for (ip, (ports, c)) in &src_ports {
        if ports.len() >= 10 {
            out.push(format!(
                "ONE SOURCE, MANY PORTS: {} probed {} distinct destination ports (possible port scan / reconnaissance)",
                ip_cc(ip, Some(c)),
                ports.len()
            ));
        }
    }
    for ((src, dst), (bytes, c)) in &egress {
        if *bytes >= 200_000_000 {
            out.push(format!(
                "LARGE OUTBOUND TRANSFER: {src} sent {:.0} MB to {} (possible data exfiltration)",
                *bytes as f64 / 1_000_000.0,
                ip_cc(dst, Some(c))
            ));
        }
    }
    for r in records {
        let hour: u32 = r.ts.get(11..13).and_then(|h| h.parse().ok()).unwrap_or(12);
        let user = r.user.as_deref().unwrap_or("");
        if r.event_type == "sudo" && r.severity == "high" {
            let cmd = r.message.split("COMMAND=").nth(1).unwrap_or("");
            out.push(format!("SENSITIVE ROOT COMMAND: {user} ran `{cmd}` via sudo (possible privilege escalation)"));
        }
        if r.event_type == "login_success"
            && cc(r) != "??"
            && !policy.expected_countries.is_empty()
            && !policy.expected_countries.iter().any(|c| c == cc(r))
        {
            out.push(format!(
                "LOGIN FROM UNEXPECTED COUNTRY: {user} logged in from {}/{} at {} (outside expected countries; check travel / account takeover)",
                r.src_ip.as_deref().unwrap_or("?"),
                cc(r),
                r.ts
            ));
        }
        if (r.event_type == "login_success" || r.event_type == "sudo") && hour < 6 && !user.starts_with("svc_") {
            out.push(format!("OFF-HOURS ACTIVITY: {user} {} at {} UTC", r.event_type, r.ts.get(11..16).unwrap_or("")));
        }
    }
    for (user, ccs) in &user_cc {
        let foreign: Vec<&String> = ccs.iter().filter(|c| c.as_str() != "LAN" && c.as_str() != "??").collect();
        if foreign.len() >= 2 {
            out.push(format!(
                "SAME USER, MULTIPLE COUNTRIES: {user} logged in from {} in this window (possible impossible travel)",
                foreign.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" and ")
            ));
        }
    }
    out.dedup();
    out.truncate(6);
    out
}

fn header(records: &[&Record], policy: &Policy) -> String {
    let first = records.first().unwrap();
    let last = records.last().unwrap();
    let mut hosts: Vec<&str> = records.iter().map(|r| r.host.as_str()).collect();
    hosts.sort();
    hosts.dedup();
    let mut lines = vec![format!(
        "[{} | hosts: {} | {} -> {} | {} events]",
        first.source,
        hosts.join(", "),
        first.ts,
        last.ts,
        records.len()
    )];
    let sig = signals(records, policy);
    if sig.is_empty() {
        lines.push("signals: none (routine activity)".to_string());
    } else {
        lines.push(format!("signals:\n  ! {}", sig.join("\n  ! ")));
    }
    lines.push(format!(
        "events: {}",
        top_counts(records.iter().map(|r| r.event_type.clone()), 6).replace('(', " x").replace(')', "")
    ));
    let sev = records.iter().filter(|r| r.severity != "info").map(|r| r.severity.clone());
    let sev_s = top_counts(sev, 4);
    if !sev_s.is_empty() {
        lines.push(format!("severity: {sev_s}"));
    }
    let users = top_counts(records.iter().filter_map(|r| r.user.clone()), 5);
    if !users.is_empty() {
        lines.push(format!("users: {users}"));
    }
    let src = top_counts(
        records.iter().filter_map(|r| {
            r.src_ip.as_ref().map(|ip| ip_cc(ip, r.src_country.as_deref()))
        }),
        5,
    );
    if !src.is_empty() {
        lines.push(format!("src: {src}"));
    }
    if first.source == "firewall" {
        let dst = top_counts(
            records.iter().filter_map(|r| {
                r.dst_ip.as_ref().map(|ip| ip_cc(ip, r.dst_country.as_deref()))
            }),
            4,
        );
        if !dst.is_empty() {
            lines.push(format!("dst: {dst}"));
        }
        let ports = top_counts(records.iter().filter_map(|r| r.dst_port.map(|p| p.to_string())), 6);
        let n_ports = {
            let mut p: Vec<i64> = records.iter().filter_map(|r| r.dst_port).collect();
            p.sort();
            p.dedup();
            p.len()
        };
        lines.push(format!("dst_ports: {n_ports} distinct; top {ports}"));
    }
    let bytes: i64 = records.iter().filter_map(|r| r.bytes_out).sum();
    if bytes > 0 {
        lines.push(format!("bytes_out_total: {} ({:.1} MB)", bytes, bytes as f64 / 1_000_000.0));
    }
    lines.join("\n")
}

fn line(r: &Record) -> String {
    match r.src_country.as_deref() {
        Some(c) if c != "??" => format!("{} {} {} [{}] {}", r.record_id, r.ts, r.host, c, r.message),
        _ => format!("{} {} {} {}", r.record_id, r.ts, r.host, r.message),
    }
}

/// Full evidence text: summary header + one line per record. This is hashed and shown to the LLM.
pub fn render_text(records: &[&Record], policy: &Policy) -> String {
    let mut s = header(records, policy);
    s.push_str("\n--\n");
    s.push_str(&records.iter().map(|r| line(r)).collect::<Vec<_>>().join("\n"));
    s
}

fn template_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{4,}\b").unwrap())
}

/// Compact text used only for computing the embedding (saves free-tier embedding tokens):
/// header + distinct message templates with counts.
pub fn render_embed_text(records: &[&Record], policy: &Policy) -> String {
    let mut order: Vec<String> = Vec::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for r in records {
        let t = template_re().replace_all(&r.message, "N").to_string();
        let e = counts.entry(t.clone()).or_insert(0);
        if *e == 0 {
            order.push(t);
        }
        *e += 1;
    }
    let mut s = header(records, policy);
    s.push_str("\n--\n");
    let body: Vec<String> = order.iter().take(4).map(|t| format!("x{} {}", counts[t], t)).collect();
    s.push_str(&body.join("\n"));
    if order.len() > 4 {
        s.push_str(&format!("\n... {} more distinct messages", order.len() - 4));
    }
    s
}
