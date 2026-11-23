// TrustLog RAG presentation generator (pptxgenjs). Writes ../TrustLog_RAG.pptx
const pptxgen = require("pptxgenjs");
const path = require("path");
const SKILL = "/home/anirudhk/.claude/skills/synced/12ea435a-d088-4750-8275-7082d7ec8dbe_ca1f7ab7-52d0-484f-95b5-ab0a2a898ec8/pptx";
const { applyTheme } = require(SKILL + "/scripts/apply_theme.js");

const OUT = path.resolve(__dirname, "..", "TrustLog_RAG.pptx");

const THEME = {
  name: "TrustLog",
  headFontFace: "Calibri",
  bodyFontFace: "Calibri",
  colors: {
    dk1: "16213A", lt1: "FFFFFF", dk2: "0B1F3A", lt2: "EEF3F7",
    accent1: "0E9AA7", // teal
    accent2: "1E9E5A", // green (verified)
    accent3: "D64545", // red (tampered)
    accent4: "E3A008", // amber (warning)
    accent5: "5B6B82", // slate (muted)
    accent6: "BFE6EA", // light teal
    hlink: "0E9AA7", folHlink: "5B6B82",
  },
};
const HEX = THEME.colors;

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5
pres.theme = { headFontFace: THEME.headFontFace, bodyFontFace: THEME.bodyFontFace };
pres.title = "TrustLog RAG";
pres.subject = "Tamper-evident question answering over security logs";

const C = pres.SchemeColor;
const INK = C.text1, NAVY = C.text2, WHITE = C.background1, PALE = C.background2;
const TEAL = C.accent1, GREEN = C.accent2, RED = C.accent3, AMBER = C.accent4, SLATE = C.accent5, LTEAL = C.accent6;
const MONO = "Courier New";
const SH = pres.shapes;

// ---------- layouts ----------
pres.defineSlideMaster({
  title: "CONTENT",
  background: { color: WHITE },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.5, y: 0.35, w: 12.3, h: 0.8, fontSize: 32, bold: true, color: NAVY, valign: "middle", margin: 0 }, text: "" } },
    { text: { text: "TrustLog RAG", options: { x: 0.5, y: 7.02, w: 4, h: 0.3, fontSize: 10, color: SLATE, margin: 0 } } },
  ],
  slideNumber: { x: 12.2, y: 7.02, w: 0.63, h: 0.3, fontSize: 10, color: SLATE, align: "right" },
});
pres.defineSlideMaster({
  title: "DARK",
  background: { color: NAVY },
  objects: [
    { placeholder: { options: { name: "title", type: "title", x: 0.5, y: 0.35, w: 12.3, h: 0.8, fontSize: 32, bold: true, color: WHITE, valign: "middle", margin: 0 }, text: "" } },
    { text: { text: "TrustLog RAG", options: { x: 0.5, y: 7.02, w: 4, h: 0.3, fontSize: 10, color: LTEAL, margin: 0 } } },
  ],
  slideNumber: { x: 12.2, y: 7.02, w: 0.63, h: 0.3, fontSize: 10, color: LTEAL, align: "right" },
});
pres.defineSlideMaster({ title: "COVER", background: { color: NAVY }, objects: [] });

// ---------- helpers ----------
let objN = 0;
const nm = (p) => `${p}-${++objN}`;
function T(s, text, o) {
  s.addText(text, Object.assign({ isTextBox: true, margin: 0, fontSize: 16, color: INK, valign: "top", objectName: nm("text") }, o));
}
function box(s, x, y, w, h, o = {}) {
  const opts = {
    x, y, w, h, rectRadius: o.radius ?? 0.08,
    fill: { color: o.fill ?? PALE, transparency: o.transp ?? 0 },
    line: o.line ? { color: o.line, width: o.lineW ?? 1.25, dashType: o.dash ?? "solid" } : { type: "none" },
    objectName: nm("box"),
  };
  if (o.text !== undefined) {
    s.addText(o.text, Object.assign(opts, {
      shape: SH.ROUNDED_RECTANGLE, fontSize: o.size ?? 14, color: o.color ?? INK, bold: o.bold ?? false,
      align: o.align ?? "center", valign: o.valign ?? "middle", margin: o.margin ?? 4, fontFace: o.font,
    }));
  } else s.addShape(SH.ROUNDED_RECTANGLE, opts);
}
function arrow(s, x1, y1, x2, y2, color = SLATE, o = {}) {
  if (y2 < y1) { [x1, y1, x2, y2] = [x2, y2, x1, y1]; o = Object.assign({}, o, { rev: !o.rev }); }
  const line = { color, width: o.width ?? 1.75, dashType: o.dash ?? "solid" };
  if (!o.noHead) { if (o.rev) line.beginArrowType = "triangle"; else line.endArrowType = "triangle"; }
  s.addShape(SH.LINE, { x: Math.min(x1, x2), y: y1, w: Math.abs(x2 - x1), h: y2 - y1, flipH: x2 < x1, line, objectName: nm("arrow") });
}
const KIND = {
  ok: [GREEN, WHITE], bad: [RED, WHITE], warn: [AMBER, NAVY], muted: [SLATE, WHITE], teal: [TEAL, WHITE],
};
function badge(s, label, x, y, kind = "bad", o = {}) {
  const size = o.size ?? 10;
  const w = o.w ?? label.length * size * 0.6 / 72 + 0.26;
  const h = o.h ?? 0.32;
  const [f, c] = KIND[kind];
  s.addText(label, {
    shape: SH.ROUNDED_RECTANGLE, rectRadius: 0.06, x, y, w, h, fill: { color: f }, line: { type: "none" },
    fontFace: MONO, fontSize: size, bold: true, color: c, align: "center", valign: "middle", margin: 0, objectName: nm("badge"),
  });
  return w;
}
// terminal panel: lines = array of arrays of runs [{t, c?, b?}] or strings
function term(s, x, y, w, h, title, lines, o = {}) {
  s.addShape(SH.ROUNDED_RECTANGLE, { x, y, w, h, rectRadius: 0.08, fill: { color: NAVY }, line: o.line ? { color: o.line, width: 2 } : { type: "none" }, objectName: nm("terminal") });
  let top = y + 0.12;
  if (title) {
    T(s, title, { x: x + 0.2, y: top, w: w - 0.4, h: 0.28, fontSize: 12, bold: true, color: LTEAL });
    top += 0.36;
  }
  const runs = [];
  lines.forEach((ln, i) => {
    const parts = typeof ln === "string" ? [{ t: ln }] : ln;
    parts.forEach((p, j) => {
      const last = j === parts.length - 1 && i < lines.length - 1;
      runs.push({ text: p.t, options: { color: p.c ?? WHITE, bold: !!p.b, breakLine: last, fontFace: MONO } });
    });
  });
  T(s, runs, { x: x + 0.2, y: top, w: w - 0.4, h: y + h - top - 0.1, fontSize: o.size ?? 11, fontFace: MONO, paraSpaceAfter: 4 });
}
function bullets(s, items, o) {
  const runs = items.map((it, i) => {
    const arr = Array.isArray(it) ? it : [{ text: it }];
    return arr.map((r, j) => ({ text: r.text, options: Object.assign({ bullet: j === 0 ? { indent: 16 } : undefined }, r.options || {}, { breakLine: j === arr.length - 1 && i < items.length - 1 }) }));
  }).flat();
  T(s, runs, Object.assign({ fontSize: 16, paraSpaceAfter: 8 }, o));
}
const slide = (master, title, sect) => {
  const s = pres.addSlide({ masterName: master, sectionTitle: sect });
  if (title) s.addText(title, { placeholder: "title" });
  return s;
};

// =====================================================================
pres.addSection({ title: "Introduction" });

// 1 ---------- Title ----------
{
  const s = pres.addSlide({ masterName: "COVER", sectionTitle: "Introduction" });
  T(s, "TrustLog RAG", { x: 0.8, y: 1.55, w: 11.5, h: 1.1, fontSize: 54, bold: true, color: WHITE });
  T(s, "Tamper-evident question answering over security logs", { x: 0.8, y: 2.7, w: 11.5, h: 0.6, fontSize: 28, color: LTEAL });
  T(s, "Rust-sealed logs + verified LangChain RAG", { x: 0.8, y: 3.4, w: 11.5, h: 0.45, fontSize: 20, color: WHITE });
  T(s, "[Your name]  ·  [Course]  ·  [Date]", { x: 0.8, y: 4.15, w: 11.5, h: 0.4, fontSize: 16, color: LTEAL });
  // motif: a short hash chain of sealed batches
  const y = 5.55, bw = 1.55, gap = 0.55;
  ["B0001", "B0002", "B0003", "B0004", "B0005"].forEach((b, i) => {
    const x = 0.8 + i * (bw + gap);
    box(s, x, y, bw, 0.62, { fill: NAVY, line: TEAL, lineW: 1.5, text: b, font: MONO, size: 14, color: WHITE, bold: true });
    if (i < 4) arrow(s, x + bw + 0.05, y + 0.31, x + bw + gap - 0.05, y + 0.31, TEAL);
  });
  badge(s, "VERIFIED", 0.8 + 5 * (bw + gap) - 0.35, y + 0.15, "ok", { size: 12, h: 0.34 });
  T(s, "each batch hash covers the previous one", { x: 0.8, y: 6.3, w: 8, h: 0.3, fontSize: 12, color: LTEAL, fontFace: MONO });
  s.addNotes("Hi, I am presenting TrustLog RAG. It is an assistant that answers questions about security logs, like 'was there a brute-force attack?'. What makes it different is that the logs are cryptographically sealed in a Rust core, and the AI is only allowed to read evidence that has been proven unchanged since it was sealed. The chain of boxes here is the idea in miniature: every batch of logs is linked to the one before it.");
}

// 2 ---------- Problem ----------
{
  const s = slide("CONTENT", "An LLM is only as honest as what it reads", "Introduction");
  T(s, "Analysts drown in logs. An LLM can explain them in plain language, but it repeats whatever the lines it is given say.", { x: 0.5, y: 1.4, w: 12.3, h: 0.8, fontSize: 20, color: INK });
  const labels = ["Log store\nraw security logs", "Search index\nwhat the AI retrieves from", "LLM\nexplains the evidence", "Answer\nfor the analyst"];
  const bw = 2.6, step = 3.23, y = 2.65;
  labels.forEach((l, i) => {
    const x = 0.5 + i * step;
    const [h, sub] = l.split("\n");
    box(s, x, y, bw, 1.05, { fill: i === 2 ? NAVY : PALE, text: [{ text: h, options: { bold: true, fontSize: 18, breakLine: true, color: i === 2 ? WHITE : NAVY } }, { text: sub, options: { fontSize: 13, color: i === 2 ? LTEAL : SLATE } }] });
    if (i < 3) arrow(s, x + bw + 0.06, y + 0.52, x + step - 0.06, y + 0.52, SLATE);
  });
  const atk = [["A · Edit the log store", "change, delete or insert log lines"], ["B · Poison the index", "RAG poisoning: rewrite or inject retrievable text"]];
  atk.forEach(([h, sub], i) => {
    const x = 0.5 + i * step;
    arrow(s, x + bw / 2, 4.55, x + bw / 2, y + 1.1, RED);
    box(s, x, 4.6, bw, 1.0, { fill: RED, transp: 88, line: RED, text: [{ text: h, options: { bold: true, color: RED, fontSize: 15, breakLine: true } }, { text: sub, options: { fontSize: 12, color: INK } }] });
  });
  T(s, "Two attack surfaces", { x: 7.0, y: 4.75, w: 5.8, h: 0.4, fontSize: 18, bold: true, color: RED });
  T(s, "Both change what the model reads without touching the model.", { x: 7.0, y: 5.15, w: 5.8, h: 0.6, fontSize: 15, color: INK });
  box(s, 0.5, 5.95, 12.3, 0.8, { fill: NAVY, text: "A normal RAG pipeline cannot tell the difference.", size: 22, bold: true, color: WHITE });
  s.addNotes("Security teams produce far more log lines than anyone can read, so it is tempting to let an LLM summarise them. The catch is that the LLM simply trusts the text it is handed. There are two places an attacker can interfere: the log store itself, and the search index the AI retrieves from, which is called RAG poisoning. A standard retrieval pipeline has no way to notice either one.");
}

// 3 ---------- Idea + threat model ----------
{
  const s = slide("CONTENT", "Idea and threat model", "Introduction");
  box(s, 0.5, 1.4, 12.3, 0.85, { fill: TEAL, transp: 85, text: [{ text: "Idea: ", options: { bold: true, color: TEAL } }, { text: "seal logs cryptographically when they are written; re-verify every piece of evidence before the LLM reads it." }], size: 18, align: "left", margin: 0.2 });
  const cards = [
    ["ATTACKER", "teal", ["Can write to the log database or the search index", "Hardest case: an insider who also holds the signing key", "Goal: hide or fake events"]],
    ["GUARANTEED", "ok", ["Any change after sealing is detected", "Changed data never reaches the LLM", "Every record ID the LLM cites is checked"]],
    ["NOT GUARANTEED", "warn", ["That the logs were true when written", "That the LLM reasons correctly"]],
  ];
  cards.forEach(([h, k, items], i) => {
    const x = 0.5 + i * 4.2;
    box(s, x, 2.6, 3.9, 3.5, { fill: PALE });
    badge(s, h, x + 0.3, 2.85, k, { size: 13, h: 0.4 });
    bullets(s, items, { x: x + 0.3, y: 3.5, w: 3.35, h: 2.5, fontSize: 17 });
  });
  s.addNotes("The idea is simple: seal on write, verify on read. My attacker can write to the database or to the search index, and in the hardest case is an insider who also has the signing key; their goal is to hide or fake events. What I guarantee is that any change after sealing is detected and the changed data never reaches the LLM. I am clear about what I do not guarantee: that the logs were true when they were written, or that the LLM reasons correctly.");
}

// 4 ---------- Architecture ----------
pres.addSection({ title: "How it works" });
{
  const s = slide("CONTENT", "Architecture: seal on write, verify on read", "How it works");
  T(s, "PHASE A · SEAL (Rust core)", { x: 0.5, y: 1.3, w: 5, h: 0.3, fontSize: 13, bold: true, color: TEAL, charSpacing: 1 });
  const A = [["raw .log", ""], ["Parse", "19-field Record"], ["Canonical JSON", "one exact byte form"], ["Leaf hash", "SHA-256"], ["Merkle root", "per 256 records"], ["Header → batch_hash", "Ed25519 signature"]];
  const aw = 1.8, ag = 0.3;
  A.forEach(([h, sub], i) => {
    const x = 0.5 + i * (aw + ag);
    box(s, x, 1.65, aw, 0.95, { fill: i === 5 ? NAVY : PALE, text: sub ? [{ text: h, options: { bold: true, breakLine: true, color: i === 5 ? WHITE : NAVY } }, { text: sub, options: { fontSize: 11, color: i === 5 ? LTEAL : SLATE } }] : [{ text: h, options: { bold: true, color: NAVY, fontFace: MONO } }], size: 14 });
    if (i < 5) arrow(s, x + aw + 0.03, 2.12, x + aw + ag - 0.03, 2.12, SLATE);
  });
  // stores
  box(s, 0.5, 3.05, 5.4, 0.85, { fill: AMBER, transp: 85, line: AMBER, dash: "dash", align: "left", margin: 12, text: [{ text: "Search indexes: untrusted copies", options: { bold: true, breakLine: true, color: NAVY } }, { text: "Chroma (Gemini embeddings) + BM25, used only to find things", options: { fontSize: 12 } }], size: 14 });
  box(s, 6.2, 3.05, 6.65, 0.85, { fill: GREEN, transp: 85, line: GREEN, align: "left", margin: 12, text: [{ text: "Trusted ledger", options: { bold: true, breakLine: true, color: NAVY } }, { text: "SQLite (STRICT tables) + signed witness + RFC 3161 anchor", options: { fontSize: 12 } }], size: 14 });
  arrow(s, 11.4, 2.62, 11.4, 3.03, NAVY);
  arrow(s, 6.18, 3.47, 5.92, 3.47, SLATE, { dash: "dash" });
  T(s, "PHASE B · ANSWER (on read)", { x: 0.5, y: 4.15, w: 3.4, h: 0.3, fontSize: 13, bold: true, color: TEAL, charSpacing: 1 });
  const B = [["Question", ""], ["Expand", "LLM rewrite"], ["Retrieve", "hybrid + RRF"], ["Verify", "in Rust"], ["Stats", "exact SQL"], ["Generate", "strict JSON"], ["Validate", "citations"]];
  const bw = 1.55, bg = 0.25, by = 4.75;
  B.forEach(([h, sub], i) => {
    const x = 0.5 + i * (bw + bg);
    const hi = i === 3;
    box(s, x, by, bw, 0.95, { fill: hi ? TEAL : (i === 0 ? WHITE : PALE), line: i === 0 ? SLATE : undefined, text: sub ? [{ text: h, options: { bold: true, breakLine: true, color: hi ? WHITE : NAVY } }, { text: sub, options: { fontSize: 11, color: hi ? WHITE : SLATE } }] : [{ text: h, options: { bold: true, color: NAVY } }], size: 15 });
    if (i < 6) arrow(s, x + bw + 0.03, by + 0.47, x + bw + bg - 0.03, by + 0.47, SLATE);
  });
  const cx = (i) => 0.5 + i * (bw + bg) + bw / 2;
  arrow(s, cx(2), 3.92, cx(2), by - 0.03, AMBER, { dash: "dash" });
  arrow(s, cx(3), 3.92, cx(3), by - 0.03, GREEN);
  arrow(s, cx(4), 3.92, cx(4), by - 0.03, GREEN);
  T(s, [
    { text: "Header = ", options: { bold: true } }, { text: "prev_hash · merkle_root · chunks_root · policy_hash · counts · times · key_id", options: { fontFace: MONO, breakLine: true } },
    { text: "Phase B is a LangChain chain of six runnables ", options: {} }, { text: "(trustlog/pipeline.py)", options: { fontFace: MONO } },
  ], { x: 0.5, y: 5.95, w: 12.3, h: 0.75, fontSize: 13, color: SLATE, paraSpaceAfter: 4 });
  s.addNotes("This is the whole system on one slide. Phase A runs in Rust when logs arrive: each line is parsed into a fixed record, written as canonical JSON, hashed, grouped into Merkle trees of 256 records, and each batch header is hashed and signed with Ed25519, then stored with a signed witness and an external timestamp. The search indexes are only untrusted copies used to find things. Phase B answers a question as a LangChain chain of six steps, and the key step is Verify: retrieved evidence is checked against the sealed ledger in Rust before the LLM ever sees it.");
}

// 5 ---------- Log line to record ----------
{
  const s = slide("CONTENT", "From log line to hashable record", "How it works");
  term(s, 0.5, 1.35, 12.3, 0.72, null, [[{ t: "2026-11-02T01:31:48Z ssh-bastion sshd[19814]: Failed password for invalid user user from 192.0.2.28 port 33807 ssh2", c: WHITE }]], { size: 11 });
  T(s, "raw line (auth.log, line 1)", { x: 0.5, y: 2.12, w: 4, h: 0.28, fontSize: 11, color: SLATE });
  arrow(s, 3.6, 2.15, 3.6, 2.55, TEAL);
  T(s, "parse.rs", { x: 3.75, y: 2.15, w: 2, h: 0.3, fontSize: 11, color: TEAL, fontFace: MONO, bold: true });
  // record card
  box(s, 0.5, 2.6, 6.6, 3.15, { fill: PALE });
  T(s, [{ text: "Record R0000033", options: { bold: true, color: NAVY, fontFace: MONO } }, { text: "   19 fixed fields, null where n/a", options: { color: SLATE, fontSize: 12 } }], { x: 0.75, y: 2.75, w: 6.2, h: 0.35, fontSize: 15 });
  const kv = [["event_type", "login_failure"], ["severity", "medium"], ["user", "\"user\""], ["src_ip", "192.0.2.28"], ["src_country", "CN"], ["dst_ip", "10.0.0.5"], ["dst_port", "22"], ["protocol", "ssh"], ["origin", "auth.log:000001"]];
  kv.forEach(([k, v], i) => {
    const col = i < 5 ? 0 : 1, row = i < 5 ? i : i - 5;
    const x = 0.75 + col * 3.2, y = 3.25 + row * 0.47;
    T(s, k, { x, y, w: 1.4, h: 0.38, fontSize: 12, color: SLATE, fontFace: MONO, valign: "middle" });
    T(s, v, { x: x + 1.45, y, w: 1.75, h: 0.38, fontSize: 12, color: NAVY, fontFace: MONO, bold: true, valign: "middle" });
  });
  // right column: canonical -> hash
  box(s, 7.5, 2.6, 5.3, 1.0, { fill: WHITE, line: TEAL, align: "left", margin: 12, size: 13, text: [{ text: "Canonical JSON  ", options: { bold: true, color: NAVY, fontSize: 15 } }, { text: "canonical.rs", options: { fontFace: MONO, color: TEAL, breakLine: true } }, { text: "sorted keys · no whitespace · UTF-8 · integers only" }] });
  arrow(s, 10.15, 3.62, 10.15, 3.92, TEAL);
  T(s, [{ text: "leaf = SHA-256(0x00 ‖ canonical JSON)", options: { fontFace: MONO, bold: true, color: NAVY } }], { x: 7.5, y: 3.95, w: 5.3, h: 0.35, fontSize: 13, align: "center" });
  term(s, 7.5, 4.35, 5.3, 1.4, null, [[{ t: "6bda44da98584f8d4b8cbf6ff8162cb7", c: LTEAL, b: true }], [{ t: "d0fe4f6c2997bd5c3a4901ad4a554b42", c: LTEAL, b: true }]], { size: 14 });
  // notes row
  const notes = [
    ["Two dialects, one schema", "RFC 3339 and classic BSD syslog map to one shared event vocabulary"],
    ["Nothing is dropped", "unrecognised lines become event_type \"other\"; raw message and file:line are kept"],
    ["Why canonical?", "the same data formatted differently would hash differently"],
  ];
  notes.forEach(([h, b], i) => {
    const x = 0.5 + i * 4.2;
    T(s, [{ text: h, options: { bold: true, color: TEAL, breakLine: true } }, { text: b, options: { fontSize: 14 } }], { x, y: 5.95, w: 3.9, h: 0.95, fontSize: 15 });
  });
  s.addNotes("Raw logs are messy, so the Rust parser turns two syslog formats into one record with 19 fixed fields. Here a real failed SSH login becomes record R0000033 with an event type, user, source IP and country, and its origin in the file. Lines the parser does not recognise are kept as 'other', never thrown away. Before hashing, the record is written as canonical JSON: sorted keys, no spaces, integers only. That matters because the same data formatted differently would give a different hash. The leaf hash is SHA-256 of a zero byte plus that JSON, and I checked this value by hand.");
}

// 6 ---------- Merkle ----------
{
  const s = slide("CONTENT", "Merkle tree and inclusion proof", "How it works");
  box(s, 0.5, 1.4, 6.2, 5.3, { fill: PALE });
  const nodeBox = (x, y, w, label, k) => {
    const map = { root: [NAVY, WHITE, null], proof: [AMBER, NAVY, null], target: [TEAL, WHITE, null], plain: [WHITE, NAVY, SLATE] };
    const [f, c, l] = map[k];
    box(s, x, y, w, 0.7, { fill: f, line: l, text: label, font: MONO, size: 13, bold: true, color: c });
  };
  // coordinates
  const R = [2.4, 1.75, 2.6], N = [0.9, 3.35, 2.4], L0 = [0.8, 4.95, 1.2], L1 = [2.2, 4.95, 1.2], L2 = [4.6, 4.95, 1.4];
  arrow(s, R[0] + R[2] / 2, R[1] + 0.7, N[0] + N[2] / 2, N[1], SLATE, { noHead: true });
  arrow(s, R[0] + R[2] / 2, R[1] + 0.7, L2[0] + L2[2] / 2, L2[1], SLATE, { noHead: true });
  arrow(s, N[0] + N[2] / 2, N[1] + 0.7, L0[0] + L0[2] / 2, L0[1], SLATE, { noHead: true });
  arrow(s, N[0] + N[2] / 2, N[1] + 0.7, L1[0] + L1[2] / 2, L1[1], SLATE, { noHead: true });
  nodeBox(R[0], R[1], R[2], "ROOT", "root");
  nodeBox(N[0], N[1], N[2], "node(L0,L1)", "proof");
  nodeBox(L0[0], L0[1], L0[2], "L0", "plain");
  nodeBox(L1[0], L1[1], L1[2], "L1", "plain");
  nodeBox(L2[0], L2[1], L2[2], "L2", "target");
  T(s, [{ text: "Proving L2: ", options: { bold: true } }, { text: "proof = [ node(L0,L1) ]", options: { fontFace: MONO, bold: true, color: NAVY } }, { text: "  →  verifier recomputes ROOT", options: {} }], { x: 0.8, y: 5.95, w: 5.7, h: 0.6, fontSize: 13 });
  bullets(s, [
    [{ text: "Leaf ", options: { bold: true } }, { text: "SHA-256(0x00 ‖ record)", options: { fontFace: MONO, fontSize: 14 } }],
    [{ text: "Node ", options: { bold: true } }, { text: "SHA-256(0x01 ‖ left ‖ right)", options: { fontFace: MONO, fontSize: 14 } }],
    [{ text: "Header prefix 0x02: ", options: { bold: true } }, { text: "domain separation, so a node cannot pass as a leaf" }],
    [{ text: "RFC 6962 split ", options: { bold: true } }, { text: "at the largest power of two < n, no last-node duplication" }],
    [{ text: "~8 hashes ", options: { bold: true } }, { text: "prove one record is in a batch of 256" }],
    [{ text: "Any edit, delete, insert or reorder ", options: { bold: true } }, { text: "changes the root (seq and origin are hashed)" }],
  ], { x: 7.1, y: 1.5, w: 5.7, h: 5.2, fontSize: 16, paraSpaceAfter: 12 });
  s.addNotes("Each batch of up to 256 records becomes a Merkle tree following RFC 6962. Leaves and internal nodes use different prefix bytes, 0x00 and 0x01, and headers use 0x02, so one kind of hash can never be passed off as another. In this three-leaf example, to prove L2 is in the batch I only need one extra hash, the node over L0 and L1; for 256 records it is about eight hashes. Because the sequence number and origin are inside each leaf, editing, deleting, inserting or reordering anything changes the root.");
}

// 7 ---------- Chain, signatures, witness ----------
{
  const s = slide("CONTENT", "Hash chain, signatures and witness", "How it works");
  const ins = [["records", "merkle_root"], ["chunk texts", "chunks_root"], ["detection policy", "policy_hash"], ["previous batch", "prev_hash"]];
  ins.forEach(([a, b], i) => {
    const y = 1.45 + i * 0.66;
    box(s, 0.5, y, 2.4, 0.52, { fill: PALE, text: a, size: 14, color: NAVY });
    arrow(s, 2.95, y + 0.26, 3.4, y + 0.26, SLATE);
    box(s, 3.45, y, 2.2, 0.52, { fill: WHITE, line: TEAL, text: b, font: MONO, size: 13, bold: true, color: NAVY });
    arrow(s, 5.7, y + 0.26, 6.3, 2.6, SLATE);
  });
  box(s, 6.35, 1.45, 2.3, 2.5, { fill: NAVY, text: [{ text: "Batch header", options: { bold: true, breakLine: true, color: WHITE, fontSize: 16 } }, { text: "+ counts, times, key_id", options: { color: LTEAL, fontSize: 12 } }] });
  arrow(s, 8.7, 2.7, 9.1, 2.7, SLATE);
  box(s, 9.15, 2.35, 1.65, 0.7, { fill: WHITE, line: NAVY, text: "batch_hash", font: MONO, size: 13, bold: true, color: NAVY });
  arrow(s, 10.85, 2.7, 11.2, 2.7, SLATE);
  box(s, 11.25, 2.1, 1.6, 1.2, { fill: TEAL, text: [{ text: "ONE Ed25519", options: { bold: true, breakLine: true } }, { text: "signature", options: { bold: true } }], color: WHITE, size: 14 });
  T(s, "one signature transitively covers everything", { x: 9.15, y: 3.45, w: 3.7, h: 0.35, fontSize: 12, color: TEAL, italic: true, align: "right" });
  // chain strip
  T(s, "THE CHAIN", { x: 0.5, y: 4.3, w: 3, h: 0.3, fontSize: 13, bold: true, color: TEAL, charSpacing: 1 });
  const chain = ["batch #4", "batch #5", "batch #6", "…", "batch #29"];
  chain.forEach((c, i) => {
    const x = 0.5 + i * 2.05;
    box(s, x, 4.7, 1.55, 0.62, { fill: c === "…" ? WHITE : PALE, text: c, font: MONO, size: 13, bold: true, color: NAVY });
    if (i < 4) arrow(s, x + 1.58, 5.01, x + 2.02, 5.01, TEAL);
  });
  T(s, "each header stores prev_hash", { x: 2.05, y: 5.38, w: 4, h: 0.3, fontSize: 11, color: TEAL, fontFace: MONO });
  arrow(s, 10.28, 5.01, 10.75, 5.01, SLATE, { dash: "dash" });
  box(s, 10.8, 4.6, 2.05, 0.82, { fill: GREEN, transp: 85, line: GREEN, text: [{ text: "signed witness", options: { bold: true, breakLine: true, color: NAVY } }, { text: "newest head", options: { fontSize: 12 } }], size: 14 });
  const facts = [
    ["Hash chain", "editing batch N breaks batch N+1's prev_hash"],
    ["Ed25519", "32-byte keys, 64-byte signature; verifiers need only the pinned public key"],
    ["Witness", "keys/witness.json records the newest head, so deleting recent batches is detected"],
  ];
  facts.forEach(([h, b], i) => {
    const x = 0.5 + i * 4.2;
    T(s, [{ text: h, options: { bold: true, color: TEAL, breakLine: true } }, { text: b, options: { fontSize: 14 } }], { x, y: 5.85, w: 3.9, h: 1.0, fontSize: 15 });
  });
  s.addNotes("The key insight is on the top half: the records, the chunk texts, the detection policy and the previous batch all flow into one header as four hashes. That header is hashed and signed with Ed25519, so a single signature covers everything transitively. Because each header contains the previous batch hash, editing batch N breaks batch N+1. Verifiers only need the pinned public key, and a signed witness file records the newest head so that simply deleting the latest batches is also caught.");
}

// 8 ---------- External anchor ----------
{
  const s = slide("CONTENT", "External anchor: surviving a stolen key", "How it works");
  box(s, 0.5, 1.4, 12.3, 0.95, { fill: RED, transp: 88, line: RED, align: "left", margin: 12, size: 16, text: [{ text: "Problem: ", options: { bold: true, color: RED } }, { text: "if the signing key is stolen, an insider can rewrite history and re-sign it. Every signature and the witness still verify." }] });
  const flow = [["Signed chain head", "batch_hash of the newest batch"], ["Time-Stamp Authority", "free FreeTSA, RFC 3161"], ["TSA-signed token", "verified with openssl"]];
  flow.forEach(([h, sub], i) => {
    const x = 0.5 + i * 4.2;
    box(s, x, 2.7, 3.9, 1.05, { fill: i === 1 ? NAVY : PALE, text: [{ text: h, options: { bold: true, breakLine: true, color: i === 1 ? WHITE : NAVY, fontSize: 17 } }, { text: sub, options: { fontSize: 13, color: i === 1 ? LTEAL : SLATE } }] });
    if (i < 2) arrow(s, x + 3.93, 3.22, x + 4.17, 3.22, SLATE);
  });
  T(s, "The TSA's signature is something the attacker does not have.", { x: 0.5, y: 3.9, w: 12.3, h: 0.4, fontSize: 15, italic: true, color: TEAL, align: "center" });
  // outcome
  box(s, 0.5, 4.55, 7.6, 1.55, { fill: PALE });
  T(s, "Rewrite any batch up to an anchored head", { x: 0.75, y: 4.7, w: 7.2, h: 0.4, fontSize: 16, bold: true, color: NAVY });
  T(s, "hash changes  →", { x: 0.75, y: 5.3, w: 1.9, h: 0.4, fontSize: 15, valign: "middle" });
  badge(s, "ANCHOR_MISMATCH", 2.7, 5.33, "bad", { size: 13, h: 0.36 });
  T(s, "→  ALL evidence withheld", { x: 5.25, y: 5.3, w: 2.8, h: 0.4, fontSize: 15, bold: true, color: RED, valign: "middle" });
  box(s, 8.4, 4.55, 4.4, 1.55, { fill: AMBER, transp: 82, line: AMBER, align: "left", margin: 12, valign: "top", size: 14, text: [{ text: "Limit", options: { bold: true, color: NAVY, fontSize: 16, breakLine: true } }, { text: "Protects history only up to the last anchor; anchor often." }] });
  s.addNotes("Signatures alone have one weakness: if the signing key is stolen, an insider can rewrite history and re-sign everything, and every internal check passes. So I send the signed chain head to an independent time-stamp authority, FreeTSA, using RFC 3161, and verify its token with openssl. The attacker does not have the authority's key, so if any batch up to an anchored head is rewritten, the hash no longer matches and the pipeline withholds all evidence. The limit is that this only protects history up to the most recent anchor.");
}

// 9 ---------- Search layer ----------
{
  const s = slide("CONTENT", "Protecting the search layer", "How it works");
  term(s, 0.5, 1.4, 5.6, 3.2, "chunk text, rendered by Rust (schematic)", [
    [{ t: "SUMMARY: counts, users, IPs,", c: WHITE }], [{ t: "         ports, bytes", c: WHITE }],
    [{ t: "SIGNALS:", c: LTEAL, b: true }],
    [{ t: " REPEATED LOGIN FAILURES", c: AMBER, b: true }],
    [{ t: " ONE SOURCE MANY PORTS", c: AMBER, b: true }],
    [{ t: " LARGE OUTBOUND TRANSFER", c: AMBER, b: true }],
    [{ t: " LOGIN FROM UNEXPECTED COUNTRY", c: AMBER, b: true }],
    [{ t: " OFF-HOURS ACTIVITY", c: AMBER, b: true }],
    [{ t: "+ the 20 log lines", c: WHITE }],
  ], { size: 12 });
  const stats = [["30", "sealed batches"], ["405", "sealed chunks"]];
  stats.forEach(([n, l], i) => {
    const x = 0.5 + i * 2.95;
    box(s, x, 4.85, 2.65, 1.85, { fill: PALE });
    T(s, n, { x, y: 5.0, w: 2.65, h: 0.9, fontSize: 48, bold: true, color: TEAL, align: "center" });
    T(s, l, { x, y: 5.95, w: 2.65, h: 0.4, fontSize: 14, color: SLATE, align: "center" });
  });
  bullets(s, [
    [{ text: "Chunk ", options: { bold: true } }, { text: "= 20 consecutive records of one source (auth or firewall)" }],
    [{ text: "Text is never stored, ", options: { bold: true } }, { text: "only its hash; Rust re-renders it from sealed records at verify time" }],
    [{ text: "Manifest ", options: { bold: true } }, { text: "{chunk_id, record_ids, text_hash}", options: { fontFace: MONO, fontSize: 13 } }, { text: " → Merkle → chunks_root in the signed header" }],
    [{ text: "Policy ", options: { bold: true } }, { text: "(expected countries) is hashed into every header: policy_hash" }],
  ], { x: 6.5, y: 1.4, w: 6.3, h: 3.3, fontSize: 16, paraSpaceAfter: 10 });
  const outs = [["INDEX_POISONED", "warn", "Index text ≠ re-rendered text", "LLM receives the sealed text instead"], ["UNKNOWN_CHUNK", "bad", "Chunk id not in the manifest", "fake chunk never reaches the LLM"]];
  outs.forEach(([b, k, h, sub], i) => {
    const x = 6.5 + i * 3.25;
    box(s, x, 4.85, 3.0, 1.85, { fill: PALE });
    badge(s, b, x + 0.2, 5.02, k, { size: 12, h: 0.36 });
    T(s, [{ text: h, options: { bold: true, breakLine: true, color: NAVY } }, { text: sub, options: { fontSize: 13 } }], { x: x + 0.2, y: 5.5, w: 2.65, h: 1.1, fontSize: 14 });
  });
  s.addNotes("The search index is a second attack surface, so I treat it as an untrusted copy. A chunk is a window of 20 consecutive records from one source, rendered by Rust into text with a summary and detection signals like repeated login failures. That text is never stored, only its hash; at verification Rust re-renders it from the sealed records and compares. If the index copy was poisoned, the LLM gets the sealed text instead, and a chunk ID that is not in the signed manifest is rejected as unknown. Even the detection policy is hashed into every header, so it cannot be quietly weakened.");
}

// 10 ---------- Pipeline ----------
{
  const s = slide("CONTENT", "The RAG pipeline, step by step", "How it works");
  const steps = [
    ["Expand", "The LLM rewrites the question into log vocabulary (lexical side only)"],
    ["Retrieve", "Hybrid semantic + BM25, Reciprocal Rank Fusion (k = 60), top 5"],
    ["Verify (Rust)", "Chain, signatures, witness, Merkle root, chunk hash, policy, anchors. Tampered → quarantined"],
    ["Stats", "Keyword-routed SQL aggregates over verified batches only; each row carries example record IDs"],
    ["Generate", "\"Use ONLY the evidence blocks\", strict JSON, temperature 0. Groq, Gemini fallback, cached"],
    ["Validate", "Every cited ID (e.g. R0000123) must exist in verified evidence or stats, else flagged invalid"],
  ];
  steps.forEach(([h, b], i) => {
    const col = i % 3, row = Math.floor(i / 3);
    const x = 0.5 + col * 4.2, y = 1.4 + row * 2.35;
    const hi = i === 2;
    box(s, x, y, 3.9, 2.1, { fill: hi ? TEAL : PALE, transp: hi ? 85 : 0, line: hi ? TEAL : undefined, lineW: 2 });
    s.addText(String(i + 1), { shape: SH.OVAL, x: x + 0.25, y: y + 0.22, w: 0.5, h: 0.5, fill: { color: hi ? TEAL : NAVY }, line: { type: "none" }, color: WHITE, bold: true, fontSize: 16, align: "center", valign: "middle", margin: 0, objectName: nm("num") });
    T(s, h, { x: x + 0.9, y: y + 0.22, w: 2.85, h: 0.5, fontSize: 19, bold: true, color: NAVY, valign: "middle" });
    T(s, b, { x: x + 0.25, y: y + 0.85, w: 3.45, h: 1.15, fontSize: 14 });
  });
  box(s, 0.5, 6.15, 12.3, 0.6, { fill: NAVY, text: [{ text: "No verified evidence → the LLM is not called.", options: { bold: true } }], color: WHITE, size: 17 });
  s.addNotes("Here are the six steps of the LangChain chain. First the LLM rewrites the question into log vocabulary, which only feeds the keyword side of search. Retrieval fuses semantic and BM25 results with reciprocal rank fusion and keeps the top five. Then Rust verifies everything: chain, signatures, witness, Merkle root, chunk hash, policy and anchors, and anything tampered is quarantined. Exact statistics are computed over verified batches only, the LLM answers in strict JSON using only the evidence, and finally every cited record ID is checked. If nothing verifies, the LLM is not called at all.");
}

// 11 ---------- Defence matrix ----------
pres.addSection({ title: "Attacks and evidence" });
{
  const s = slide("CONTENT", "Defence matrix: 11 attacks, 11 detected", "Attacks and evidence");
  const rows = [
    ["T1", "Edit a record", "DB write", "Merkle root recompute", ["BATCH_TAMPERED"]],
    ["T2", "Delete a record", "DB write", "Merkle root recompute", ["BATCH_TAMPERED"]],
    ["T3", "Insert a forged record", "DB write", "Merkle root recompute", ["BATCH_TAMPERED"]],
    ["T4", "Reorder records", "DB write", "Merkle root (seq is hashed)", ["BATCH_TAMPERED"]],
    ["T5", "Edit + recompute all hashes", "DB write", "Signature; next batch's prev_hash", ["BAD_SIGNATURE", "CHAIN_BROKEN"]],
    ["T6", "Rewrite chain with own key", "DB write + own key", "Pinned public key (witness too)", ["BAD_SIGNATURE"]],
    ["T7", "Delete newest batches", "DB write", "Signed witness ≠ ledger head", ["WITNESS_MISMATCH"]],
    ["T8", "Poison vector-store copy", "Index write", "Re-rendered sealed text", ["INDEX_POISONED"]],
    ["T9", "Inject a fake chunk", "Index write", "Sealed chunk manifest", ["UNKNOWN_CHUNK"]],
    ["T10", "Weaken sealed policy", "DB write", "policy_hash in every header", ["BATCH_TAMPERED"]],
    ["T11", "Rewrite with STOLEN real key", "DB write + real key", "External RFC 3161 anchor only", ["ANCHOR_MISMATCH"]],
  ];
  const hdr = ["", "Attack", "Attacker needs", "Caught by", "Signal"].map((t) => ({ text: t, options: { bold: true, color: WHITE, fill: { color: NAVY } } }));
  const data = [hdr].concat(rows.map((r, i) => {
    const hi = r[0] === "T11";
    const base = { fill: { color: hi ? "FBE3E3" : (i % 2 ? "FFFFFF" : HEX.lt2) } };
    return [
      { text: r[0], options: Object.assign({ bold: true, fontFace: MONO, color: hi ? RED : NAVY }, base) },
      { text: r[1], options: Object.assign({ bold: hi }, base) },
      { text: r[2], options: Object.assign({}, base) },
      { text: r[3], options: Object.assign({}, base) },
      { text: r[4].join(" + "), options: Object.assign({}, base, { fontFace: MONO, bold: true, color: r[4][0] === "INDEX_POISONED" ? "9A6B00" : RED, fontSize: 11 }) },
    ];
  }));
  s.addTable(data, { x: 0.5, y: 1.35, w: 12.3, colW: [0.65, 3.35, 2.1, 3.35, 2.85], rowH: 0.37, fontSize: 12, color: INK, margin: [0, 0.08, 0, 0.08], valign: "middle", border: { type: "none" }, objectName: nm("table") });
  T(s, [{ text: "11/11 detected  ", options: { bold: true, color: GREEN, fontSize: 22 } }, { text: "Without TrustLog all 11 go undetected; for T8/T9 an unprotected LLM reads the poisoned or fake text.", options: { fontSize: 15 } }], { x: 0.5, y: 6.0, w: 12.3, h: 0.8, valign: "middle" });
  s.addNotes("This table is the security evaluation: eleven simulated attacks and which layer catches each one. Simple edits, deletes, inserts and reorders break the Merkle root. Recomputing the hashes breaks the signature and the chain, re-signing with another key fails under the pinned public key, deleting recent batches trips the witness, and the two index attacks are caught by re-rendering and the sealed manifest. T11, the insider with the real stolen key, passes every internal check and is only caught by the external anchor. All eleven were detected; without TrustLog none would be.");
}

// 12 ---------- Demo 1 ----------
{
  const s = slide("CONTENT", "Demo evidence 1: editing one record (T1)", "Attacks and evidence");
  term(s, 0.5, 1.35, 7.4, 0.95, "1 · verify (before)", [[{ t: "OK", c: "3FD08A", b: true }, { t: " | batches 30 | witness OK | chain failures 0 | content failures 0" }]]);
  term(s, 0.5, 2.45, 7.4, 1.2, "2 · tamper edit_record --record R0001352", [[{ t: "T1 direct edit: changed R0001352 src_ip 203.0.113.45 -> 10.0.0.77 (message rewritten to match)" }]]);
  term(s, 0.5, 3.8, 7.4, 1.55, "3 · verify (after)", [
    [{ t: "FAILED", c: "FF7B7B", b: true }, { t: " | batches 30 | witness OK | chain failures 0 | content failures 1" }],
    [{ t: "#5: " }, { t: "BATCH_TAMPERED", c: "FF7B7B", b: true }, { t: " Merkle root mismatch: recomputed …, sealed …" }],
  ]);
  term(s, 0.5, 5.5, 7.4, 0.95, "5 · tamper reset", [[{ t: "ledger verifies OK again", c: "3FD08A", b: true }]]);
  // right: ask comparison
  box(s, 8.2, 1.35, 4.65, 5.1, { fill: PALE });
  T(s, [{ text: "4 · ask ", options: { bold: true, color: NAVY } }, { text: "\"Failed password for alice from 203.0.113.45\"", options: { fontFace: MONO, fontSize: 11, color: NAVY } }], { x: 8.4, y: 1.5, w: 4.3, h: 0.6, fontSize: 13 });
  T(s, "chunk", { x: 8.4, y: 2.2, w: 1.1, h: 0.3, fontSize: 11, bold: true, color: SLATE });
  T(s, "verified", { x: 9.6, y: 2.2, w: 1.5, h: 0.3, fontSize: 11, bold: true, color: SLATE, align: "center" });
  T(s, "--no-verify", { x: 11.2, y: 2.2, w: 1.5, h: 0.3, fontSize: 11, bold: true, color: SLATE, align: "center", fontFace: MONO });
  const chunks = [["B0004-C01", 1], ["B0004-C03", 1], ["B0004-C04", 1], ["B0005-C00", 0], ["B0005-C01", 0], ["B0005-C02", 0]];
  chunks.forEach(([c, ok], i) => {
    const y = 2.6 + i * 0.47;
    T(s, c, { x: 8.4, y, w: 1.15, h: 0.34, fontSize: 11, fontFace: MONO, bold: true, color: NAVY, valign: "middle" });
    badge(s, ok ? "VERIFIED" : "BATCH_TAMPERED", 9.6, y + 0.02, ok ? "ok" : "bad", { size: 10, w: 1.5, h: 0.3 });
    badge(s, "UNVERIFIED", 11.2, y + 0.02, "warn", { size: 10, w: 1.5, h: 0.3 });
  });
  T(s, [{ text: "Whole batch #5 is quarantined: ", options: { bold: true, color: RED } }, { text: "the Merkle root is per batch. A normal RAG passes all six chunks through, including the edited batch." }], { x: 8.4, y: 5.45, w: 4.3, h: 0.95, fontSize: 13 });
  s.addNotes("This is real output from the project. Before the attack the ledger verifies with 30 batches and zero failures. I then edit record R0001352 and change the attacker's IP 203.0.113.45 to an internal address, rewriting the message to match. Verification now fails on batch 5 with a Merkle root mismatch. When I ask about the alice brute force, the chunks from batch 4 are verified, but all chunks from batch 5 are quarantined because the root covers the whole batch; with verification turned off, all six would go straight to the LLM. After tamper reset the ledger is OK again.");
}

// 13 ---------- Demo 2 ----------
{
  const s = slide("CONTENT", "Demo evidence 2: the harder attacks", "Attacks and evidence");
  const R_ = "FF7B7B";
  const panels = [
    ["T5 · edit + recompute hashes", [[{ t: "#5: " }, { t: "BAD_SIGNATURE", c: R_, b: true }, { t: " …" }], [{ t: "#6: " }, { t: "CHAIN_BROKEN", c: R_, b: true }, { t: " prev_hash … does not match batch #5 hash …" }]]],
    ["T6 · re-sign with attacker's own key", [[{ t: "witness " }, { t: "BAD_SIGNATURE", c: R_, b: true }, { t: " | chain failures 25" }], [{ t: "#5..#29 rejected under the pinned public key", c: LTEAL }]]],
    ["T7 · delete the newest batches", [[{ t: "batches 28 | witness " }, { t: "WITNESS_MISMATCH", c: R_, b: true }, { t: ": ledger head is #27 but signed witness says #29 - batches removed or replaced" }]]],
    ["T9 · inject a fake chunk", [[{ t: "B0004-C99 " }, { t: "UNKNOWN_CHUNK", c: R_, b: true }, { t: " chunk id is not in the sealed chunk manifest" }]]],
    ["T10 · weaken the sealed policy", [[{ t: "all 30 batches " }, { t: "BATCH_TAMPERED", c: R_, b: true }], [{ t: "detection policy changed since sealing" }]]],
  ];
  panels.forEach(([h, lines], i) => {
    const col = i % 2, row = Math.floor(i / 2);
    term(s, 0.5 + col * 6.25, 1.35 + row * 1.85, 6.05, 1.65, h, lines, { size: 12 });
  });
  box(s, 6.75, 5.05, 6.05, 1.65, { fill: RED, transp: 88, line: RED, align: "left", margin: 12, size: 15, text: [{ text: "Next: T11", options: { bold: true, color: RED, fontSize: 18, breakLine: true } }, { text: "the stolen-key insider, where every internal check says OK" }] });
  s.addNotes("These are the harder attacks, again from real runs. If the attacker recomputes the hashes, the signature fails and the next batch's prev_hash no longer matches. If they re-sign batches 5 to 29 with their own key, those signatures and the witness fail under my pinned public key. Deleting the two newest batches is caught by the witness, a fake chunk is rejected because it is not in the sealed manifest, and weakening the detection policy marks all 30 batches as tampered.");
}

// 14 ---------- T11 dramatic ----------
{
  const s = slide("DARK", "T11: every internal check says OK", "Attacks and evidence");
  T(s, "Insider with the STOLEN real signing key changes R0001352 (203.0.113.45 → 10.0.0.77) and re-signs batches #5..#29 and the witness.", { x: 0.5, y: 1.3, w: 12.3, h: 0.75, fontSize: 17, color: LTEAL });
  // internal
  T(s, "INTERNAL CHECKS", { x: 0.5, y: 2.25, w: 5.9, h: 0.3, fontSize: 13, bold: true, color: LTEAL, charSpacing: 1 });
  term(s, 0.5, 2.65, 5.9, 1.25, null, [[{ t: "OK", c: "3FD08A", b: true }, { t: " | batches 30 | witness OK |" }], [{ t: "chain failures 0 | content failures 0" }]], { size: 13, line: GREEN });
  ["Merkle roots", "Signatures", "Hash chain", "Witness"].forEach((l, i) => {
    const y = 4.15 + i * 0.6;
    badge(s, "PASS", 0.5, y, "ok", { size: 12, w: 0.9, h: 0.4 });
    T(s, l, { x: 1.6, y, w: 4.5, h: 0.4, fontSize: 17, color: WHITE, valign: "middle" });
  });
  // external
  T(s, "EXTERNAL RFC 3161 ANCHOR", { x: 6.9, y: 2.25, w: 5.9, h: 0.3, fontSize: 13, bold: true, color: "FF7B7B", charSpacing: 1 });
  term(s, 6.9, 2.65, 5.9, 2.4, null, [
    [{ t: "external anchors: " }, { t: "ANCHOR_MISMATCH", c: "FF7B7B", b: true }],
    [{ t: "batch #29 hash changed since it was anchored … : history was rewritten" }],
  ], { size: 13, line: RED });
  box(s, 6.9, 5.3, 5.9, 1.3, { fill: RED, text: [{ text: "Pipeline withholds ALL evidence", options: { bold: true, breakLine: true, fontSize: 20 } }, { text: "the LLM sees nothing from the rewritten ledger", options: { fontSize: 14 } }], color: WHITE });
  T(s, "Only the external witness knows.", { x: 0.5, y: 6.65, w: 6, h: 0.35, fontSize: 15, italic: true, color: LTEAL });
  s.addNotes("This is the most important demo. The attacker is an insider who stole the real signing key: they change the same record and properly re-sign batches 5 to 29 and the witness. Every internal check says OK, because all the signatures are genuinely valid. The only thing that notices is the external RFC 3161 anchor: batch 29's hash no longer matches the hash the timestamp authority signed, so verification reports ANCHOR_MISMATCH and the pipeline withholds all evidence from the LLM.");
}

// 15 ---------- Results 1 ----------
pres.addSection({ title: "Results" });
{
  const s = slide("CONTENT", "Results: retrieval and answer quality", "Results");
  s.addChart(pres.charts.BAR, [
    { name: "Hit@5", labels: ["Keyword", "BM25", "Dense", "Hybrid", "Hybrid + QE"], values: [0.792, 0.833, 0.833, 0.958, 0.958] },
    { name: "MRR", labels: ["Keyword", "BM25", "Dense", "Hybrid", "Hybrid + QE"], values: [0.708, 0.792, 0.773, 0.899, 0.903] },
  ], {
    x: 0.5, y: 1.35, w: 7.4, h: 5.4, barDir: "col", barGrouping: "clustered", barGapWidthPct: 60,
    chartColors: [HEX.accent1, HEX.dk2],
    showTitle: true, title: "Retrieval, 24 attack questions, top 5", titleFontSize: 14, titleColor: HEX.dk2, titleFontFace: "+mn-lt",
    showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "0.000", dataLabelFontSize: 10, dataLabelColor: HEX.dk1, dataLabelFontFace: "+mn-lt",
    valAxisMinVal: 0, valAxisMaxVal: 1, valAxisMajorUnit: 0.25, valAxisLabelFormatCode: "0.00",
    catAxisLabelColor: HEX.accent5, valAxisLabelColor: HEX.accent5, catAxisLabelFontSize: 12, valAxisLabelFontSize: 10,
    catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt",
    valGridLine: { color: "DDE3EA", size: 0.75 }, catGridLine: { style: "none" },
    showLegend: true, legendPos: "b", legendFontSize: 12, legendFontFace: "+mn-lt", legendColor: HEX.dk1,
    objectName: "retrieval-chart",
  });
  T(s, "ANSWER QUALITY · 8 questions vs ground truth", { x: 8.3, y: 1.35, w: 4.5, h: 0.35, fontSize: 13, bold: true, color: TEAL, charSpacing: 1 });
  const tiles = [["1.00", "names attacker IP"], ["1.00", "names target user"], ["1.00", "cites true evidence"], ["0.00", "benign false-alarm rate"]];
  tiles.forEach(([n, l], i) => {
    const x = 8.3 + (i % 2) * 2.3, y = 1.85 + Math.floor(i / 2) * 1.6;
    box(s, x, y, 2.15, 1.4, { fill: PALE });
    T(s, n, { x, y: y + 0.12, w: 2.15, h: 0.7, fontSize: 34, bold: true, color: NAVY, align: "center" });
    T(s, l, { x: x + 0.1, y: y + 0.85, w: 1.95, h: 0.45, fontSize: 13, color: SLATE, align: "center" });
  });
  box(s, 8.3, 5.1, 4.45, 1.6, { fill: NAVY });
  T(s, "1 / 54", { x: 8.3, y: 5.2, w: 4.45, h: 0.75, fontSize: 36, bold: true, color: WHITE, align: "center" });
  T(s, "citations flagged invalid by the validator", { x: 8.4, y: 5.95, w: 4.25, h: 0.6, fontSize: 14, color: LTEAL, align: "center" });
  s.addNotes("On 24 attack questions, hybrid retrieval finds a relevant chunk in the top five 95.8 percent of the time, against 79 percent for a SIEM-style keyword baseline, and query expansion nudges the MRR up to 0.903. For answer quality I scored 8 questions against ground truth: the model named the attacker IP and the target user every time, always cited true evidence, and raised no false alarms on the benign questions. Out of 54 citations, my validator flagged exactly one as invalid, which shows the check is doing real work.");
}

// 16 ---------- Results 2 ----------
{
  const s = slide("CONTENT", "Results: the cost of verification", "Results");
  box(s, 0.5, 1.4, 5.2, 5.3, { fill: PALE });
  T(s, "MEDIAN PER QUESTION", { x: 0.8, y: 1.6, w: 4.6, h: 0.3, fontSize: 13, bold: true, color: TEAL, charSpacing: 1 });
  T(s, "8.07 ms", { x: 0.8, y: 2.05, w: 4.6, h: 0.9, fontSize: 54, bold: true, color: TEAL });
  T(s, "integrity verification", { x: 0.8, y: 2.95, w: 4.6, h: 0.4, fontSize: 16, color: INK });
  T(s, "25.8 s", { x: 0.8, y: 3.6, w: 4.6, h: 0.9, fontSize: 54, bold: true, color: NAVY });
  T(s, "LLM call (incl. free-tier waits)", { x: 0.8, y: 4.5, w: 4.6, h: 0.4, fontSize: 16, color: INK });
  box(s, 0.8, 5.3, 4.6, 1.1, { fill: NAVY, text: [{ text: "≈ 0.03%", options: { bold: true, fontSize: 26, breakLine: true } }, { text: "of end-to-end latency", options: { fontSize: 14, color: LTEAL } }], color: WHITE });
  // scaling chart
  s.addChart(pres.charts.BAR, [
    { name: "Seal", labels: ["10,000 records", "100,000 records"], values: [74.8, 783.5] },
    { name: "Full verify", labels: ["10,000 records", "100,000 records"], values: [59.6, 595.1] },
  ], {
    x: 6.1, y: 1.35, w: 6.7, h: 3.2, barDir: "col", barGrouping: "clustered", barGapWidthPct: 70,
    chartColors: [HEX.dk2, HEX.accent1],
    showTitle: true, title: "Rust core scaling (ms)", titleFontSize: 14, titleColor: HEX.dk2, titleFontFace: "+mn-lt",
    showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: "0", dataLabelFontSize: 10, dataLabelColor: HEX.dk1, dataLabelFontFace: "+mn-lt",
    valAxisMinVal: 0, valAxisMaxVal: 1000, valAxisMajorUnit: 250,
    catAxisLabelColor: HEX.accent5, valAxisLabelColor: HEX.accent5, catAxisLabelFontSize: 12, valAxisLabelFontSize: 10,
    catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt",
    valGridLine: { color: "DDE3EA", size: 0.75 }, catGridLine: { style: "none" },
    showLegend: true, legendPos: "b", legendFontSize: 12, legendFontFace: "+mn-lt", legendColor: HEX.dk1,
    objectName: "scaling-chart",
  });
  const H = (t) => ({ text: t, options: { bold: true, color: WHITE, fill: { color: NAVY } } });
  const rowO = (fill) => ({ fill: { color: fill } });
  s.addTable([
    [H("records"), H("seal"), H("records/s"), H("full verify"), H("chain only"), H("5 chunks")],
    ["10,000", "75 ms", "≈134k", "60 ms", "1.5 ms", "8.7 ms"].map((t) => ({ text: t, options: rowO(HEX.lt2) })),
    ["100,000", "783 ms", "≈128k", "595 ms", "13.5 ms", "20.6 ms"].map((t) => ({ text: t, options: rowO("FFFFFF") })),
  ], { x: 6.1, y: 4.8, w: 6.7, colW: [1.3, 1.0, 1.15, 1.15, 1.1, 1.0], rowH: 0.42, fontSize: 13, color: INK, align: "center", valign: "middle", margin: 0, border: { type: "none" }, objectName: nm("table") });
  T(s, "Verifying the 5 retrieved chunks stays small even at 100,000 records.", { x: 6.1, y: 6.2, w: 6.7, h: 0.5, fontSize: 14, color: SLATE });
  s.addNotes("Security is only useful if it is cheap. The median verification time per question was 8.07 milliseconds, against a median LLM time of about 25.8 seconds, so verification is roughly 0.03 percent of the end-to-end time. The Rust core also scales linearly: 100,000 records seal in 783 milliseconds, about 128 thousand records per second, and a full verify takes 595 milliseconds. What the pipeline actually runs per question, verifying five chunks, takes about 20 milliseconds even at that size.");
}

// 17 ---------- Data + eval setup ----------
{
  const s = slide("CONTENT", "Data and evaluation setup", "Results");
  const st = [["50", "users"], ["7", "days"], ["7,519", "events"], ["6", "planted attacks"]];
  st.forEach(([n, l], i) => {
    const x = 0.5 + i * 1.5;
    box(s, x, 1.4, 1.35, 1.35, { fill: PALE });
    T(s, n, { x, y: 1.5, w: 1.35, h: 0.65, fontSize: n.length > 3 ? 22 : 30, bold: true, color: TEAL, align: "center", valign: "middle" });
    T(s, l, { x: x + 0.05, y: 2.15, w: 1.25, h: 0.5, fontSize: 12, color: SLATE, align: "center" });
  });
  T(s, "Synthetic company with exact labels. Events mix firewall connections (allowed and denied), logins and sudo, plus noise designed to look like attacks.", { x: 0.5, y: 2.95, w: 5.85, h: 1.1, fontSize: 15 });
  box(s, 0.5, 4.3, 5.85, 2.4, { fill: NAVY });
  T(s, [
    { text: "Real logs", options: { bold: true, color: WHITE, fontSize: 18, breakLine: true } },
    { text: "LogHub OpenSSH_2k and Linux_2k, 2,000 lines each, scored with a silver standard derived from parsed records", options: { color: LTEAL, fontSize: 14, breakLine: true } },
    { text: " ", options: { fontSize: 8, breakLine: true } },
    { text: "Questions", options: { bold: true, color: WHITE, fontSize: 18, breakLine: true } },
    { text: "28 in total: 24 attack, 4 benign", options: { color: LTEAL, fontSize: 14 } },
  ], { x: 0.75, y: 4.45, w: 5.4, h: 2.15 });
  const atk = [
    ["S1", "SSH brute force on alice, then success", "148 failures from 203.0.113.45 (RU)"],
    ["S2", "Password spray on SSO", "neha compromised"],
    ["S3", "Impossible travel (bob)", "IN, then BR 25 min later"],
    ["S4", "Port scan", "320+ ports from 192.0.2.77"],
    ["S5", "Off-hours privilege escalation", "rahul"],
    ["S6", "Exfiltration", "~2.4 GB from 10.0.0.14 to 198.51.100.200 (HK)"],
  ];
  T(s, "PLANTED ATTACKS (exact labels)", { x: 6.75, y: 1.4, w: 6, h: 0.3, fontSize: 13, bold: true, color: TEAL, charSpacing: 1 });
  atk.forEach(([id, h, d], i) => {
    const y = 1.85 + i * 0.81;
    box(s, 6.75, y, 6.05, 0.7, { fill: i % 2 ? WHITE : PALE });
    badge(s, id, 6.9, y + 0.19, "teal", { size: 12, w: 0.55, h: 0.32 });
    T(s, [{ text: h, options: { bold: true, color: NAVY, breakLine: true } }, { text: d, options: { fontSize: 12, color: SLATE } }], { x: 7.6, y: y + 0.06, w: 5.1, h: 0.6, fontSize: 14, valign: "middle" });
  });
  s.addNotes("For evaluation I built a simulator of a 50-person company over 7 days, producing 7,519 events with six planted attacks whose exact records are labelled, from an SSH brute force on alice to a 2.4 gigabyte exfiltration to Hong Kong. The simulator also adds noise designed to look like attacks, so the system cannot just flag everything. To check the parser on real data I also used two LogHub datasets, OpenSSH and Linux with 2,000 lines each, scored against a silver standard. In total there are 28 questions: 24 about attacks and 4 benign.");
}

// 18 ---------- Engineering + testing ----------
{
  const s = slide("CONTENT", "Engineering and testing", "Results");
  const layers = [
    ["Streamlit UI", "Ask · Integrity · Tamper lab · Evaluation", PALE, NAVY],
    ["Python 3.12", "LangChain, ChromaDB, rank-bm25, Gemini embeddings, Groq / Gemini chat", PALE, NAVY],
    ["Rust crate trustlog_core", "sha2, ed25519-dalek, rusqlite, regex, PyO3, clap", NAVY, WHITE],
  ];
  layers.forEach(([h, b, f, c], i) => {
    const y = 1.4 + i * 1.2;
    box(s, 0.5, y, 6.2, 1.05, { fill: f, align: "left", margin: 12, text: [{ text: h, options: { bold: true, color: c, fontSize: 17, breakLine: true } }, { text: b, options: { fontSize: 13, color: c === WHITE ? LTEAL : SLATE } }] });
  });
  T(s, "The Rust crate ships twice: as a Python extension and as a standalone auditor CLI (trustlog) with no AI parts.", { x: 0.5, y: 5.1, w: 6.2, h: 0.8, fontSize: 14, color: SLATE });
  // tests
  [["6", "Rust unit tests"], ["17", "pytest integration tests"]].forEach(([n, l], i) => {
    const x = 7.1 + i * 2.95;
    box(s, x, 1.4, 2.75, 1.4, { fill: PALE });
    T(s, n, { x, y: 1.48, w: 2.75, h: 0.75, fontSize: 40, bold: true, color: TEAL, align: "center" });
    T(s, l, { x, y: 2.25, w: 2.75, h: 0.4, fontSize: 13, color: SLATE, align: "center" });
  });
  bullets(s, [
    "Canonical JSON, Merkle proofs for every tree size 1–40, parsers",
    "Clean ledger verifies; re-ingest is deterministic",
    "Every attack detected; tampered chunk quarantined; index poisoning and injection",
    "Real BSD-syslog parsing; live append extends the chain and refuses a tampered ledger",
    "Stolen-key rewrite passes internal checks (documents the gap anchors close)",
  ], { x: 7.1, y: 3.0, w: 5.7, h: 2.9, fontSize: 14, paraSpaceAfter: 6 });
  box(s, 7.1, 5.95, 5.7, 0.75, { fill: GREEN, transp: 85, line: GREEN, align: "left", margin: 12, text: [{ text: "All passed in my run  ", options: { bold: true, color: NAVY } }, { text: "cargo test · python -m pytest", options: { fontFace: MONO, fontSize: 12 } }], size: 15 });
  s.addNotes("The core is a Rust crate using standard libraries: sha2, ed25519-dalek and rusqlite, exposed to Python through PyO3 and also built as a standalone auditor command-line tool with no AI in it. On top sits a Python 3.12 LangChain pipeline and a Streamlit interface with four pages. I have 6 Rust unit tests, including Merkle proofs for every tree size from 1 to 40, and 17 integration tests covering clean verification, every attack, index poisoning and live appends. One test deliberately shows that a stolen-key rewrite passes the internal checks, which documents exactly the gap the external anchors close. All of them passed in my run.");
}

// 19 ---------- Limitations ----------
pres.addSection({ title: "Wrap-up" });
{
  const s = slide("CONTENT", "Limitations and future work", "Wrap-up");
  const L = [
    ["Before sealing", "Tampering before the first seal is undetectable"],
    ["Integrity ≠ truth", "The LLM can misreason; a valid citation proves the ID exists, not that it supports the claim"],
    ["Prompt injection", "Log lines are attacker-controlled text: a residual risk"],
    ["Retrieval gaps", "A relevant chunk can be missed; absence cannot be proven (ledger stats partly compensate)"],
    ["Key handling", "Keys are files; production needs an HSM/KMS, a protected public key, frequent anchoring"],
    ["Same machine", "The verifier runs beside the data, hence the standalone auditor binary"],
    ["Evaluation scope", "Synthetic data from the same simulator; 8 answer questions (rate limits); no user study"],
    ["Privacy", "Free LLM tiers send prompts to third parties"],
  ];
  L.forEach(([h, b], i) => {
    const col = i % 4, row = Math.floor(i / 4);
    const x = 0.5 + col * 3.15, y = 1.4 + row * 2.7;
    box(s, x, y, 2.9, 2.45, { fill: PALE });
    T(s, h, { x: x + 0.2, y: y + 0.2, w: 2.5, h: 0.4, fontSize: 16, bold: true, color: NAVY });
    T(s, b, { x: x + 0.2, y: y + 0.7, w: 2.5, h: 1.65, fontSize: 14 });
  });
  s.addNotes("I want to be honest about the limits. Anything changed before the first seal cannot be detected, and integrity is not truth: the model can still reason badly, and my citation check only proves a cited ID exists in verified evidence, not that it supports the claim. Log lines are attacker-controlled text, so prompt injection through logs remains a risk, and retrieval can miss a relevant chunk. For a real deployment the keys would live in an HSM, the public key somewhere attackers cannot write, with frequent anchoring. The evaluation is on synthetic data with only eight scored answers because of free-tier rate limits, and those free tiers send prompts to third parties.");
}

// 20 ---------- Takeaways ----------
{
  const s = slide("DARK", "Takeaways", "Wrap-up");
  const tk = [
    ["Seal on write, verify on read", ""],
    ["The LLM only sees re-rendered, sealed evidence", ""],
    ["Layers: Merkle → chain → signature → witness → external anchor", ""],
    ["Overhead ≈ 8 ms against ≈ 26 s of LLM time", ""],
    ["11/11 simulated attacks detected, including a stolen-key insider", ""],
  ];
  tk.forEach(([h], i) => {
    const y = 1.45 + i * 0.85;
    s.addText(String(i + 1), { shape: SH.OVAL, x: 0.5, y, w: 0.56, h: 0.56, fill: { color: TEAL }, line: { type: "none" }, color: WHITE, bold: true, fontSize: 18, align: "center", valign: "middle", margin: 0, objectName: nm("num") });
    T(s, h, { x: 1.3, y, w: 8.0, h: 0.56, fontSize: 20, color: WHITE, valign: "middle" });
  });
  box(s, 9.7, 1.45, 3.1, 4.0, { fill: TEAL, text: [{ text: "Questions?", options: { bold: true, fontSize: 30 } }], color: WHITE });
  const y = 6.0, bw = 1.3, gap = 0.45;
  ["B0027", "B0028", "B0029"].forEach((b, i) => {
    const x = 0.5 + i * (bw + gap);
    box(s, x, y, bw, 0.5, { fill: NAVY, line: TEAL, lineW: 1.5, text: b, font: MONO, size: 12, color: WHITE, bold: true });
    if (i < 2) arrow(s, x + bw + 0.04, y + 0.25, x + bw + gap - 0.04, y + 0.25, TEAL);
  });
  arrow(s, 0.5 + 3 * (bw + gap) - gap + 0.04, y + 0.25, 0.5 + 3 * (bw + gap) + 0.15, y + 0.25, TEAL, { dash: "dash" });
  box(s, 0.5 + 3 * (bw + gap) + 0.2, y, 2.0, 0.5, { fill: GREEN, text: "RFC 3161 anchor", size: 12, bold: true, color: WHITE });
  s.addNotes("To sum up: seal on write and verify on read. The LLM only ever sees evidence that Rust has re-rendered from the sealed ledger. Protection comes in layers, from Merkle trees through the hash chain, signatures and witness up to an external anchor, and the cost is around 8 milliseconds against roughly 26 seconds of LLM time. All 11 simulated attacks were detected, including the insider with a stolen key. Thank you, I am happy to take questions.");
}

// =====================================================================
pres.addSection({ title: "Appendix" });
// A1 module map
{
  const s = slide("CONTENT", "Appendix A1: module map", "Appendix");
  const rust = [["model", "Record, BatchHeader, row types"], ["parse", "raw lines → Records"], ["canonical", "canonical JSON, SHA-256, batch_hash"], ["merkle", "RFC 6962 root, proof, verify"], ["chunk", "20-line chunks, rendered text, Policy"], ["db", "SQLite STRICT schema, reads/writes"], ["sign", "Ed25519 keys, signing, witness"], ["seal", "ingest, seal_from, live append"], ["verify", "chain, witness, contents, chunks"], ["tamper", "attacks T1–T7, T10, T11"], ["bench", "synthetic ledgers for timing"], ["python", "PyO3 bindings (JSON out)"], ["main", "standalone trustlog CLI"], ["lib", "module list, export_chunks"]];
  const py = [["config", "paths, settings, datasets"], ["core", "wrapper over the Rust module"], ["generate", "log simulator + ground truth"], ["geoip", "DB-IP Lite country data"], ["embeddings", "Gemini embeddings, cache, pacing"], ["index", "builds Chroma + BM25"], ["retrieval", "keyword, bm25, dense, hybrid"], ["stats", "exact SQL ledger statistics"], ["prompts", "system prompt, JSON schema"], ["llm", "Groq → Gemini, cache, expansion"], ["pipeline", "the LangChain chain, ask()"], ["anchor", "RFC 3161 anchoring + check"], ["lab", "tamper lab, reset"], ["groundtruth", "labels → record/chunk IDs"], ["appdb", "caches and query log"], ["evaluation", "synthetic evaluation, report"], ["realeval", "real-log silver evaluation"], ["cli", "command-line entry point"]];
  const app = [["ask", "question → verified answer"], ["integrity", "verify all, proofs, anchors"], ["tamper_lab", "apply attack, compare"], ["evaluation", "report and charts"]];
  const col = (title, items, x, w, kw, rh) => {
    T(s, title, { x, y: 1.3, w, h: 0.3, fontSize: 13, bold: true, color: TEAL, charSpacing: 1 });
    items.forEach(([k, v], i) => {
      const y = 1.7 + i * rh;
      T(s, [{ text: k, options: { fontFace: MONO, bold: true, color: NAVY } }], { x, y, w: kw, h: rh, fontSize: 11, valign: "middle" });
      T(s, v, { x: x + kw, y, w: w - kw, h: rh, fontSize: 11, color: INK, valign: "middle" });
    });
  };
  col("RUST core/src/*.rs", rust, 0.5, 4.1, 1.15, 0.36);
  col("PYTHON trustlog/*.py", py, 4.85, 4.4, 1.3, 0.285);
  col("STREAMLIT app_pages/", app, 9.6, 3.2, 1.2, 0.36);
  s.addNotes("This is a reference map of the code. The Rust side holds all the cryptography and the single source of truth for chunk text; the Python side handles search, statistics, the LLM and evaluation; and the Streamlit pages give the four views I use in the demo.");
}
// A2 glossary
{
  const s = slide("CONTENT", "Appendix A2: glossary", "Appendix");
  const G = [
    ["Hash", "fixed-size fingerprint; any change gives a different value"],
    ["Canonical JSON", "one exact byte form per record, so hashes are reproducible"],
    ["Merkle tree", "tree of hashes whose root commits to every leaf"],
    ["Inclusion proof", "the sibling hashes needed to recompute the root for one leaf"],
    ["Hash chain", "each batch header contains the previous batch hash"],
    ["Ed25519", "digital signature scheme: 32-byte keys, 64-byte signatures"],
    ["Witness", "signed record of the newest chain head"],
    ["RFC 3161", "standard for a trusted third-party timestamp on a hash"],
    ["Embedding", "vector representing the meaning of a text"],
    ["BM25", "keyword ranking function based on term frequency"],
    ["RRF", "Reciprocal Rank Fusion: merges ranked lists by 1/(k + rank)"],
    ["RAG", "retrieval-augmented generation: retrieve evidence, then ask the LLM"],
    ["LangChain", "Python framework for chaining LLM steps as runnables"],
  ];
  G.forEach(([k, v], i) => {
    const col = i < 7 ? 0 : 1, row = i < 7 ? i : i - 7;
    const x = 0.5 + col * 6.3, y = 1.4 + row * 0.75;
    box(s, x, y, 6.0, 0.63, { fill: row % 2 ? WHITE : PALE });
    T(s, k, { x: x + 0.15, y, w: 1.75, h: 0.63, fontSize: 14, bold: true, color: NAVY, valign: "middle" });
    T(s, v, { x: x + 1.95, y, w: 3.95, h: 0.63, fontSize: 13, valign: "middle" });
  });
  s.addNotes("A quick glossary in case any term needs a definition during questions. The two I would point to are the inclusion proof, which lets me prove one record is in a batch with a handful of hashes, and RFC 3161, the timestamp standard behind the external anchor.");
}
// A3 cheat sheet
{
  const s = slide("CONTENT", "Appendix A3: demo cheat-sheet", "Appendix");
  const G_ = "8FA3B8";
  term(s, 0.5, 1.35, 12.3, 4.6, null, [
    [{ t: "# verify the whole ledger + external anchors", c: G_ }],
    [{ t: "uv run python -m trustlog.cli verify" }],
    [{ t: "# apply attack T1", c: G_ }],
    [{ t: "uv run python -m trustlog.cli tamper edit_record --record R0001352" }],
    [{ t: "# ask without the LLM (add --no-verify to show the unprotected pipeline)", c: G_ }],
    [{ t: "uv run python -m trustlog.cli ask \"Failed password for alice from 203.0.113.45\" --retriever bm25 --no-llm -k 6" }],
    [{ t: "# ALWAYS run afterwards", c: "FF7B7B" }],
    [{ t: "uv run python -m trustlog.cli tamper reset", b: true }],
    [{ t: "# tests and UI", c: G_ }],
    [{ t: "cd core && cargo test" }],
    [{ t: "uv run python -m pytest" }],
    [{ t: "uv run streamlit run app/streamlit_app.py" }],
  ], { size: 13 });
  box(s, 0.5, 6.1, 6.0, 0.7, { fill: AMBER, transp: 82, line: AMBER, align: "left", margin: 12, size: 13, text: [{ text: "Use python -m pytest: ", options: { bold: true } }, { text: "plain uv run pytest fails with ModuleNotFoundError" }] });
  box(s, 6.8, 6.1, 6.0, 0.7, { fill: PALE, align: "left", margin: 12, size: 13, text: [{ text: "Zero API usage: ", options: { bold: true } }, { text: "blank GROQ_API_KEY, GOOGLE_API_KEY, GEMINI_API_KEY before ask" }] });
  s.addNotes("These are the exact commands for a live demo. The order is verify, tamper, verify again, ask with and without verification, and then always tamper reset so the ledger is clean again. If I want to run ask with no API calls at all, I blank the three API key variables in the environment first.");
}

(async () => {
  await pres.writeFile({ fileName: OUT });
  await applyTheme(OUT, THEME);
  console.log("wrote", OUT);
})();
