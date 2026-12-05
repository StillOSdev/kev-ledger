#!/usr/bin/env node
'use strict';
/*
 * kev-ledger: a signed, hash-chained record of every change CISA makes to the
 * Known Exploited Vulnerabilities (KEV) catalog, including the silent ones.
 *
 *   node index.cjs init              create the ed25519 signing key (once)
 *   node index.cjs collect <src>     pull cisagov/kev-data, append new changes
 *   node index.cjs verify            check every signature and the chain
 *   node index.cjs findings          recompute the headline numbers
 *   node index.cjs feed              write record/feed.xml (Atom) of the changes that matter
 *   node index.cjs selftest          prove tampering and empty input are rejected
 *
 * Standard library only. Source of truth: the public git history of
 * https://github.com/cisagov/kev-data, so every row names the CISA commit it
 * came from and can be re-derived with one `git show`.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const DIR = __dirname;
const LEDGER = path.join(DIR, 'record', 'ledger.jsonl');
const STATE = path.join(DIR, 'record', 'state.json');
const FEED = path.join(DIR, 'record', 'feed.xml');
const KEYFILE = path.join(DIR, 'record', 'signing-key.pem');
const PUBFILE = path.join(DIR, 'record', 'signing-key.pub');
const FILE = 'known_exploited_vulnerabilities.json';
const GENESIS = '0'.repeat(64);

const die = (m) => { console.error(m); process.exit(1); };
const canonical = (v) => {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === 'object') { const o = {}; for (const k of Object.keys(v).sort()) o[k] = canonical(v[k]); return o; }
  return v;
};
const ser = (v) => JSON.stringify(canonical(v));
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const rowDigest = (row) => { const { digest, signature, ...content } = row; void digest; void signature; return sha256(ser(content)); };

/* ── keys ── */
function initKey() {
  if (fs.existsSync(KEYFILE)) die('signing key exists - refusing to overwrite');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  fs.mkdirSync(path.dirname(KEYFILE), { recursive: true });
  fs.writeFileSync(KEYFILE, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(PUBFILE, publicKey.export({ type: 'spki', format: 'pem' }));
  console.log('key created; publish', path.relative(DIR, PUBFILE));
}

/* ── ledger ── */
function readLedger(file = LEDGER) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l, i) => {
    try { return JSON.parse(l); } catch (e) { return die(`ledger line ${i + 1} is not JSON`); }
  });
}
function appendRows(contents, key, file = LEDGER) {
  const rows = readLedger(file);
  let prev = rows.length ? rows[rows.length - 1].digest : GENESIS;
  const buf = [];
  for (const c of contents) {
    const content = { prev, ...c };
    const digest = sha256(ser(content));
    buf.push(JSON.stringify({ ...content, digest, signature: crypto.sign(null, Buffer.from(digest, 'hex'), key).toString('base64') }));
    prev = digest;
  }
  if (buf.length) fs.appendFileSync(file, buf.join('\n') + '\n');
  return buf.length;
}
function verify(file = LEDGER, pubFile = PUBFILE) {
  const rows = readLedger(file);
  if (!rows.length) return { ok: false, rows: 0, errors: ['NO_INPUT: empty or absent ledger is not a clean verification'] };
  const pub = crypto.createPublicKey(fs.readFileSync(pubFile));
  const errors = [];
  let prev = GENESIS;
  rows.forEach((row, i) => {
    if (row.prev !== prev) errors.push(`row ${i + 1}: chain break (removed, reordered or inserted row)`);
    const d = rowDigest(row);
    if (d !== row.digest) errors.push(`row ${i + 1}: content altered after signing`);
    let sigOk = false;
    try { sigOk = crypto.verify(null, Buffer.from(d, 'hex'), pub, Buffer.from(String(row.signature), 'base64')); } catch (e) { sigOk = false; }
    if (!sigOk) errors.push(`row ${i + 1}: bad signature`);
    prev = row.digest;
  });
  return { ok: errors.length === 0, rows: rows.length, head: prev, errors: errors.slice(0, 20) };
}

/* ── replay CISA's git history into change events ── */
function changes(src, afterSha) {
  const git = (...a) => execFileSync('git', ['-C', src, ...a], { maxBuffer: 1 << 28 }).toString();
  const all = git('log', '--reverse', '--format=%H %cI', '--', FILE).trim().split('\n').filter(Boolean).map((l) => { const [sha, at] = l.split(' '); return { sha, at }; });
  let start = 0;
  if (afterSha) { start = all.findIndex((c) => c.sha === afterSha); if (start < 0) die('state commit not found in source history'); }
  const index = (doc) => { const m = new Map(); for (const v of (doc && doc.vulnerabilities) || []) if (v && v.cveID) m.set(v.cveID, v); return m; };
  const load = (sha) => { try { return JSON.parse(git('show', `${sha}:${FILE}`)); } catch (e) { return null; } };
  let prevDoc = afterSha ? load(afterSha) : null;
  let prev = prevDoc ? index(prevDoc) : null;
  const out = [];
  let last = afterSha || null;
  for (const c of all.slice(afterSha ? start + 1 : 0)) {
    const doc = load(c.sha);
    if (!doc) continue; // an unparseable upstream file is skipped, never read as "everything removed"
    const meta = { source_commit: c.sha, committed_at: c.at, catalogVersion: doc.catalogVersion || null };
    const cur = index(doc);
    if (prev) {
      for (const [id, v] of cur) {
        const p = prev.get(id);
        if (!p) { out.push({ ...meta, event: 'added', cveID: id, vendorProject: v.vendorProject || null, product: v.product || null, dateAdded: v.dateAdded || null, dueDate: v.dueDate || null, knownRansomwareCampaignUse: v.knownRansomwareCampaignUse || null }); continue; }
        for (const k of new Set([...Object.keys(p), ...Object.keys(v)])) {
          const a = p[k] === undefined ? null : p[k], b = v[k] === undefined ? null : v[k];
          if (JSON.stringify(a) !== JSON.stringify(b)) out.push({ ...meta, event: 'field_changed', cveID: id, field: k, from: a, to: b, entry_dateAdded: v.dateAdded || null });
        }
      }
      for (const [id, p] of prev) if (!cur.has(id)) out.push({ ...meta, event: 'removed', cveID: id, vendorProject: p.vendorProject || null, product: p.product || null, dateAdded: p.dateAdded || null });
    }
    prev = cur; last = c.sha;
  }
  return { events: out, last };
}

function collect(src) {
  if (!src) die('usage: node index.cjs collect <path-to-cisagov/kev-data clone>');
  try { execFileSync('git', ['-C', src, 'pull', '-q', '--ff-only'], { stdio: 'ignore' }); } catch (e) { /* offline: replay what we have */ }
  if (!fs.existsSync(KEYFILE)) die('no signing key - run: node index.cjs init');
  const key = crypto.createPrivateKey(fs.readFileSync(KEYFILE));
  const st = fs.existsSync(STATE) ? JSON.parse(fs.readFileSync(STATE, 'utf8')) : {};
  const { events, last } = changes(src, st.last_source_commit || null);
  const n = appendRows(events, key);
  if (last) fs.writeFileSync(STATE, JSON.stringify({ last_source_commit: last, updated_at: new Date().toISOString() }, null, 1) + '\n');
  return { appended: n, last_source_commit: last };
}

/* ── findings: every headline number, recomputed from the ledger ── */
function findings(rows = readLedger()) {
  const ev = rows;
  const flips = ev.filter((e) => e.field === 'knownRansomwareCampaignUse' && e.to === 'Known');
  const byYear = {};
  for (const f of flips) { const y = f.committed_at.slice(0, 4); byYear[y] = (byYear[y] || 0) + 1; }
  const lag = flips.map((f) => (Date.parse(f.committed_at) - Date.parse(f.entry_dateAdded)) / 864e5).filter((x) => x >= 0).sort((a, b) => a - b);
  const pct = (p) => (lag.length ? Math.round(lag[Math.min(lag.length - 1, Math.floor(p * lag.length))]) : null);
  const removed = ev.filter((e) => e.event === 'removed');
  const due = ev.filter((e) => e.field === 'dueDate');
  const dueEarlier = due.filter((e) => e.from && e.to && e.to < e.from);
  const edits = ev.filter((e) => e.event === 'field_changed' && !['knownRansomwareCampaignUse', 'forensicTriage'].includes(e.field));
  const first = ev.length ? ev[0].committed_at : null, last = ev.length ? ev[ev.length - 1].committed_at : null;
  return {
    window: { first_change: first, last_change: last },
    rows: ev.length,
    added: ev.filter((e) => e.event === 'added').length,
    ransomware_flips_to_known: { total: flips.length, by_year: byYear, days_after_listing: { median: pct(0.5), p90: pct(0.9), max: lag.length ? Math.round(lag[lag.length - 1]) : null } },
    removed: removed.map((e) => ({ cveID: e.cveID, vendorProject: e.vendorProject, product: e.product, removed_at: e.committed_at, source_commit: e.source_commit })),
    due_date_changes: { total: due.length, moved_earlier: dueEarlier.length },
    other_silent_edits: edits.length,
  };
}

/* ── Atom feed: ransomware flips, removals, deadline changes ── */
function feed(rows = readLedger(), file = FEED) {
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const pick = rows.filter((e) => (e.field === 'knownRansomwareCampaignUse' && e.to === 'Known') || e.event === 'removed' || e.field === 'dueDate').slice(-100).reverse();
  const title = (e) => e.event === 'removed' ? `${e.cveID} removed from KEV`
    : e.field === 'dueDate' ? `${e.cveID} federal deadline changed ${e.from} -> ${e.to}`
      : `${e.cveID} now known to be used in ransomware campaigns`;
  const updated = pick.length ? new Date(pick[0].committed_at).toISOString() : new Date(0).toISOString();
  const entries = pick.map((e) => `<entry><id>urn:kev-ledger:${e.digest}</id><title>${esc(title(e))}</title><updated>${new Date(e.committed_at).toISOString()}</updated><link href="https://github.com/cisagov/kev-data/commit/${esc(e.source_commit)}"/><summary>${esc(`CISA KEV catalog ${e.catalogVersion}. Signed ledger row ${e.digest.slice(0, 16)}.`)}</summary></entry>`).join('\n');
  fs.writeFileSync(file, `<?xml version="1.0" encoding="utf-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom"><title>kev-ledger: silent changes to CISA KEV</title><id>urn:kev-ledger:feed</id><updated>${updated}</updated>\n${entries}\n</feed>\n`);
  return pick.length;
}

/* ── selftest: the case that must fail is part of the test ── */
function selftest() {
  const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'kev-'));
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pubf = path.join(tmp, 'k.pub'); fs.writeFileSync(pubf, publicKey.export({ type: 'spki', format: 'pem' }));
  const led = path.join(tmp, 'l.jsonl');
  let pass = 0, fail = 0; const t = (n, c) => { if (c) pass++; else { fail++; console.log('FAIL', n); } };
  t('empty ledger is NO_INPUT, not clean', !verify(led, pubf).ok && /NO_INPUT/.test(verify(led, pubf).errors[0]));
  appendRows([{ event: 'added', cveID: 'CVE-0000-0001', committed_at: '2025-01-01T00:00:00Z' }, { event: 'field_changed', cveID: 'CVE-0000-0001', field: 'knownRansomwareCampaignUse', from: 'Unknown', to: 'Known', entry_dateAdded: '2025-01-01', committed_at: '2025-03-01T00:00:00Z' }, { event: 'removed', cveID: 'CVE-0000-0002', committed_at: '2025-04-01T00:00:00Z' }], privateKey, led);
  t('honest ledger verifies', verify(led, pubf).ok);
  const lines = fs.readFileSync(led, 'utf8').split('\n').filter(Boolean);
  const edit = JSON.parse(lines[1]); edit.to = 'Unknown'; fs.writeFileSync(led + '.a', [lines[0], JSON.stringify(edit), lines[2]].join('\n') + '\n');
  t('a one-field edit is rejected', !verify(led + '.a', pubf).ok);
  fs.writeFileSync(led + '.b', [lines[0], lines[2]].join('\n') + '\n');
  t('a deleted row is rejected', !verify(led + '.b', pubf).ok);
  const other = crypto.generateKeyPairSync('ed25519'); const r = JSON.parse(lines[2]);
  r.signature = crypto.sign(null, Buffer.from(r.digest, 'hex'), other.privateKey).toString('base64');
  fs.writeFileSync(led + '.c', [lines[0], lines[1], JSON.stringify(r)].join('\n') + '\n');
  t('a row signed by another key is rejected', !verify(led + '.c', pubf).ok);
  const f = findings(readLedger(led));
  t('findings count the flip', f.ransomware_flips_to_known.total === 1 && f.ransomware_flips_to_known.days_after_listing.median === 59);
  t('findings count the removal', f.removed.length === 1);
  console.log(`selftest: ${pass} passed, ${fail} failed`);
  return fail === 0;
}

module.exports = { verify, findings, changes, appendRows, readLedger, feed, rowDigest };

if (require.main === module) {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === 'init') initKey();
  else if (cmd === 'collect') { const r = collect(arg); const nf = feed(); console.log(JSON.stringify({ ...r, feed_entries: nf })); }
  else if (cmd === 'verify') { const r = verify(); console.log(JSON.stringify(r, null, 1)); process.exit(r.ok ? 0 : 1); }
  else if (cmd === 'findings') console.log(JSON.stringify(findings(), null, 1));
  else if (cmd === 'feed') console.log('feed entries:', feed());
  else if (cmd === 'selftest') process.exit(selftest() ? 0 : 1);
  else { console.log('usage: node index.cjs init|collect <src>|verify|findings|feed|selftest'); process.exit(2); }
}
