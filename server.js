"use strict";

const http = require("http");
const https = require("https");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { pipeline, Transform } = require("stream");

const ROOT = __dirname;

function fatal(msg) {
  console.error("Clouder: " + msg);
  process.exit(1);
}

if (typeof fetch !== "function") fatal("Node.js 18 or newer is required.");

/* ---------- config ---------- */

function parseToml(src) {
  const out = {};
  for (const raw of src.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line[0] === "#" || line[0] === "[") continue;
    const eq = line.indexOf("=");
    if (eq < 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (val[0] === '"') {
      out[key] = val.slice(1, val.lastIndexOf('"'));
      continue;
    }
    val = val.replace(/\s+#.*$/, "");
    const num = val.replace(/_/g, "");
    if (val === "true") out[key] = true;
    else if (val === "false") out[key] = false;
    else if (/^-?\d+(\.\d+)?$/.test(num)) out[key] = Number(num);
    else out[key] = val;
  }
  return out;
}

function loadConfig() {
  try {
    return parseToml(fs.readFileSync(path.join(ROOT, "config.toml"), "utf8"));
  } catch (e) {
    if (e.code === "ENOENT") return {};
    throw e;
  }
}

const cfg = Object.assign(
  {
    host: "0.0.0.0",
    port: 3000,
    base_url: "",
    allowed_origins: "",
    trust_proxy: false,
    data_dir: "data",
    max_file_mb: 50,
    max_text_kb: 512,
    ai_max_kb: 64,
    ai_scan_mb: 10,
    rate_limit_per_hour: 60,
    default_expiry_hours: 24,
    max_expiry_hours: 720,
    storage: "local",
    github_owner: "ZoderStudio",
    github_repo: "clouder-data",
    github_branch: "main",
    github_max_file_mb: 25,
    tls_cert: "",
    tls_key: "",
    api_price_idr: 5000,
    api_days: 30,
    api_rate_limit_per_hour: 600,
    api_max_text_kb: 2048,
    midtrans_env: "sandbox",
  },
  loadConfig()
);

const SECRET = process.env.CLOUDER_SECRET || "";
const GH_TOKEN = process.env.GITHUB_TOKEN || "";
const USE_GH = cfg.storage === "github";

if (USE_GH) {
  if (!GH_TOKEN) fatal("GITHUB_TOKEN is not set.");
  if (SECRET.length < 16) fatal("CLOUDER_SECRET must be at least 16 characters.");
}

const FILE_MB = USE_GH ? Math.min(cfg.max_file_mb, cfg.github_max_file_mb) : cfg.max_file_mb;
const STARTED = Date.now();

const DATA = path.resolve(ROOT, cfg.data_dir);
const RECDIR = path.join(DATA, "records");
fs.mkdirSync(RECDIR, { recursive: true });

/* ---------- crypto ---------- */

function deriveKey(kind, id) {
  return Buffer.from(crypto.hkdfSync("sha256", SECRET, "clouder-v1", kind + ":" + id, 32));
}

function seal(kind, id, buf) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", deriveKey(kind, id), iv);
  const enc = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), enc]);
}

function unseal(kind, id, buf) {
  const d = crypto.createDecipheriv("aes-256-gcm", deriveKey(kind, id), buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([d.update(buf.subarray(28)), d.final()]);
}

const COOKIE_KEY = SECRET ? deriveKey("cookie", "global") : crypto.randomBytes(32);
const sha256hex = (s) => crypto.createHash("sha256").update(s).digest("hex");

function safeEq(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/* ---------- GitHub storage ---------- */

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ghBase = "/repos/" + cfg.github_owner + "/" + cfg.github_repo;
let ghChain = Promise.resolve();

function ghQueue(fn) {
  const run = ghChain.then(() => fn());
  ghChain = run.catch(() => {});
  return run;
}

async function ghFetch(method, apiPath, body, accept) {
  const payload = body ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined;
  for (let attempt = 0; attempt < 4; attempt++) {
    const res = await fetch("https://api.github.com" + apiPath, {
      method,
      headers: Object.assign(
        {
          Authorization: "Bearer " + GH_TOKEN,
          Accept: accept || "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": "clouder",
        },
        payload ? { "Content-Type": "application/json" } : {}
      ),
      body: payload,
    });
    const retry = res.status >= 500 || res.status === 429 || (res.status === 403 && res.headers.get("retry-after")) || (res.status === 409 && method !== "GET");
    if (retry && attempt < 3) {
      await sleep(1500 * (attempt + 1));
      continue;
    }
    return res;
  }
  throw new Error("GitHub API kept failing");
}

async function ghPut(repoPath, buf, message, sha) {
  const payload =
    '{"message":' + JSON.stringify(message) +
    ',"branch":' + JSON.stringify(cfg.github_branch) +
    (sha ? ',"sha":' + JSON.stringify(sha) : "") +
    ',"content":"' + buf.toString("base64") + '"}';
  const res = await ghFetch("PUT", ghBase + "/contents/" + repoPath, payload);
  if (!res.ok) throw new Error("GitHub PUT " + repoPath + " failed (" + res.status + ")");
  return (await res.json()).content.sha;
}

async function ghDelete(repoPath, sha, message) {
  const res = await ghFetch("DELETE", ghBase + "/contents/" + repoPath, { message, sha, branch: cfg.github_branch });
  if (!res.ok && res.status !== 404 && res.status !== 422) throw new Error("GitHub DELETE " + repoPath + " failed (" + res.status + ")");
}

async function ghBlob(sha) {
  const res = await ghFetch("GET", ghBase + "/git/blobs/" + sha, null, "application/vnd.github.raw+json");
  if (!res.ok) throw new Error("GitHub blob fetch failed (" + res.status + ")");
  return Buffer.from(await res.arrayBuffer());
}

async function ghTree() {
  const res = await ghFetch("GET", ghBase + "/git/trees/" + encodeURIComponent(cfg.github_branch) + "?recursive=1");
  if (res.status === 409) return [];
  if (!res.ok) throw new Error("GitHub tree fetch failed (" + res.status + ")");
  const j = await res.json();
  if (j.truncated) console.warn("Clouder: GitHub tree was truncated, some items may not be restored.");
  return j.tree;
}

async function ghEnsureRepo() {
  let res = await ghFetch("GET", ghBase);
  if (res.status === 404) {
    res = await ghFetch("POST", "/orgs/" + cfg.github_owner + "/repos", {
      name: cfg.github_repo,
      private: true,
      auto_init: true,
      description: "Clouder encrypted storage",
    });
    if (!res.ok) throw new Error("Cannot create repo " + cfg.github_owner + "/" + cfg.github_repo + " (" + res.status + "). Create it manually or check token permissions.");
    await sleep(3000);
  } else if (!res.ok) {
    throw new Error("Cannot access repo " + cfg.github_owner + "/" + cfg.github_repo + " (" + res.status + ")");
  }
}

/* ---------- store: items ---------- */

const byId = new Map();
const byAid = new Map();
const fetching = new Map();

const blobPath = (id) => path.join(DATA, id + ".bin");
const metaPath = (id) => path.join(DATA, id + ".json");

function persist(item) {
  fs.writeFile(metaPath(item.id), JSON.stringify(item), () => {});
}

function pushItem(item) {
  return ghQueue(async () => {
    const blobSha = await ghPut("blobs/" + item.id + ".bin", seal("blob", item.id, fs.readFileSync(blobPath(item.id))), "add " + item.id);
    try {
      const { gh, ...rest } = item;
      const metaSha = await ghPut("meta/" + item.id + ".json", seal("meta", item.id, Buffer.from(JSON.stringify(rest))), "meta " + item.id);
      item.gh = { blob: blobSha, meta: metaSha };
    } catch (e) {
      await ghDelete("blobs/" + item.id + ".bin", blobSha, "rollback " + item.id).catch(() => {});
      throw e;
    }
  });
}

function removeItem(item) {
  byId.delete(item.id);
  byAid.delete(item.aid);
  fs.unlink(blobPath(item.id), () => {});
  fs.unlink(metaPath(item.id), () => {});
  if (USE_GH && item.gh) {
    const gh = item.gh;
    ghQueue(async () => {
      if (gh.blob) await ghDelete("blobs/" + item.id + ".bin", gh.blob, "rm " + item.id);
      if (gh.meta) await ghDelete("meta/" + item.id + ".json", gh.meta, "rm " + item.id);
    }).catch((e) => console.error("Clouder: GitHub cleanup failed: " + e.message));
  }
}

function lookup(map, key) {
  const item = map.get(key);
  if (!item) return null;
  if (item.expires_at <= Date.now()) {
    removeItem(item);
    return null;
  }
  return item;
}

function ensureLocal(item) {
  if (fs.existsSync(blobPath(item.id))) return Promise.resolve();
  if (!USE_GH || !item.gh || !item.gh.blob) return Promise.reject(new Error("blob missing"));
  if (fetching.has(item.id)) return fetching.get(item.id);
  const p = ghBlob(item.gh.blob)
    .then((raw) => {
      const tmp = blobPath(item.id) + ".part";
      fs.writeFileSync(tmp, unseal("blob", item.id, raw));
      fs.renameSync(tmp, blobPath(item.id));
    })
    .finally(() => fetching.delete(item.id));
  fetching.set(item.id, p);
  return p;
}

function needBlob(res, item, fn) {
  ensureLocal(item).then(
    () => {
      try {
        fn();
      } catch (e) {
        console.error(e);
        if (!res.headersSent) text(res, 500, "Internal error\n");
      }
    },
    (e) => {
      console.error("Clouder: " + e.message);
      text(res, 502, "error: storage unavailable\n");
    }
  );
}

/* ---------- store: API keys and orders ---------- */

const records = { keys: new Map(), orders: new Map() };
const keysByHash = new Map();
const recSha = new Map();

const recPath = (kind, id) => kind + "/" + id + ".json";
const recFile = (kind, id) => path.join(RECDIR, kind + "-" + id + ".json");

function register(kind, obj) {
  records[kind].set(obj.id, obj);
  if (kind === "keys") keysByHash.set(obj.hash, obj);
}

async function saveRecord(kind, obj) {
  register(kind, obj);
  fs.writeFileSync(recFile(kind, obj.id), JSON.stringify(obj));
  if (!USE_GH) return;
  await ghQueue(async () => {
    const p = recPath(kind, obj.id);
    const sha = await ghPut(p, seal("rec", kind + "-" + obj.id, Buffer.from(JSON.stringify(obj))), "rec " + obj.id, recSha.get(p));
    recSha.set(p, sha);
  });
}

function deleteRecord(kind, id) {
  const obj = records[kind].get(id);
  records[kind].delete(id);
  if (obj && kind === "keys") keysByHash.delete(obj.hash);
  fs.unlink(recFile(kind, id), () => {});
  const p = recPath(kind, id);
  const sha = recSha.get(p);
  recSha.delete(p);
  if (!USE_GH || !sha) return Promise.resolve();
  return ghQueue(() => ghDelete(p, sha, "rm " + id));
}

function loadRecords() {
  for (const f of fs.readdirSync(RECDIR)) {
    const m = /^(keys|orders)-([A-Za-z0-9-]+)\.json$/.exec(f);
    if (!m) continue;
    try {
      register(m[1], JSON.parse(fs.readFileSync(path.join(RECDIR, f), "utf8")));
    } catch (e) {
      /* skip corrupt record */
    }
  }
}

function sweepRecords() {
  const now = Date.now();
  const limit = 3 * 86400000;
  for (const o of [...records.orders.values()]) {
    if (o.status !== "paid" && now - o.created_at > limit) {
      deleteRecord("orders", o.id).catch((e) => console.error("Clouder: " + e.message));
    }
  }
  const pendingKeys = new Set([...records.orders.values()].map((o) => o.key_id));
  for (const k of [...records.keys.values()]) {
    if (k.paid_until === 0 && now - k.created_at > limit && !pendingKeys.has(k.id)) {
      deleteRecord("keys", k.id).catch((e) => console.error("Clouder: " + e.message));
    }
  }
}

/* ---------- restore from GitHub ---------- */

function loadAll() {
  for (const f of fs.readdirSync(DATA)) {
    const full = path.join(DATA, f);
    if (f.endsWith(".part")) {
      fs.unlinkSync(full);
    } else if (f.endsWith(".json") && f !== "stats.json") {
      try {
        const item = JSON.parse(fs.readFileSync(full, "utf8"));
        if (!USE_GH && !fs.existsSync(blobPath(item.id))) {
          fs.unlinkSync(full);
          continue;
        }
        byId.set(item.id, item);
        byAid.set(item.aid, item);
      } catch (e) {
        /* skip corrupt meta */
      }
    }
  }
}

async function restoreFromGithub() {
  await ghEnsureRepo();
  const tree = await ghTree();
  const metas = new Map();
  const blobs = new Map();
  const recs = [];
  for (const e of tree) {
    if (e.type !== "blob") continue;
    let m = /^meta\/([A-Za-z0-9]+)\.json$/.exec(e.path);
    if (m) {
      metas.set(m[1], e.sha);
      continue;
    }
    m = /^blobs\/([A-Za-z0-9]+)\.bin$/.exec(e.path);
    if (m) {
      blobs.set(m[1], e.sha);
      continue;
    }
    m = /^(keys|orders)\/([A-Za-z0-9-]+)\.json$/.exec(e.path);
    if (m) recs.push({ kind: m[1], id: m[2], sha: e.sha });
  }

  const ids = [...metas.keys()];
  let next = 0;
  let restored = 0;

  async function worker() {
    while (next < ids.length) {
      const id = ids[next++];
      const gh = { blob: blobs.get(id), meta: metas.get(id) };
      try {
        const known = byId.get(id);
        if (known) {
          known.gh = gh;
          continue;
        }
        if (!gh.blob) continue;
        const item = JSON.parse(unseal("meta", id, await ghBlob(gh.meta)).toString("utf8"));
        item.gh = gh;
        if (item.expires_at <= Date.now()) {
          removeItem(item);
          continue;
        }
        byId.set(item.id, item);
        byAid.set(item.aid, item);
        persist(item);
        restored++;
      } catch (e) {
        console.error("Clouder: could not restore " + id + ": " + e.message);
      }
    }
  }

  await Promise.all([worker(), worker(), worker(), worker()]);

  let restoredRecs = 0;
  for (const r of recs) {
    recSha.set(recPath(r.kind, r.id), r.sha);
    if (records[r.kind].has(r.id)) continue;
    try {
      const obj = JSON.parse(unseal("rec", r.kind + "-" + r.id, await ghBlob(r.sha)).toString("utf8"));
      register(r.kind, obj);
      fs.writeFileSync(recFile(r.kind, r.id), JSON.stringify(obj));
      restoredRecs++;
    } catch (e) {
      console.error("Clouder: could not restore " + r.kind + "/" + r.id + ": " + e.message);
    }
  }
  console.log("Clouder: restored " + restored + " item(s) and " + restoredRecs + " record(s) from GitHub.");
}

function sweep() {
  const now = Date.now();
  for (const item of [...byId.values()]) {
    if (item.expires_at <= now) removeItem(item);
  }
  sweepRecords();
}

const ALPHA = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function randId(n) {
  const b = crypto.randomBytes(n);
  let s = "";
  for (let i = 0; i < n; i++) s += ALPHA[b[i] % ALPHA.length];
  return s;
}

function freshId(map, n) {
  let id = randId(n);
  while (map.has(id)) id = randId(n);
  return id;
}

/* ---------- stats ---------- */

const STATS_FILE = path.join(DATA, "stats.json");
let stats = { since: Date.now(), uploads: 0, downloads: 0, ai_reads: 0, bytes: 0, daily: {} };
try {
  stats = Object.assign(stats, JSON.parse(fs.readFileSync(STATS_FILE, "utf8")));
} catch (e) {
  /* first run */
}
let statsTimer = null;

function flushStats() {
  clearTimeout(statsTimer);
  statsTimer = null;
  try {
    fs.writeFileSync(STATS_FILE, JSON.stringify(stats));
  } catch (e) {
    /* ignore */
  }
}

function bump(field, amount) {
  stats[field] += amount === undefined ? 1 : amount;
  const key = { uploads: "u", downloads: "d", ai_reads: "a" }[field];
  if (key) {
    const day = new Date().toISOString().slice(0, 10);
    const d = stats.daily[day] || (stats.daily[day] = { u: 0, d: 0, a: 0 });
    d[key]++;
    const keys = Object.keys(stats.daily).sort();
    while (keys.length > 30) delete stats.daily[keys.shift()];
  }
  if (!statsTimer) statsTimer = setTimeout(flushStats, 5000);
}

function computeStats() {
  const now = Date.now();
  let active = 0;
  let bytes = 0;
  let prot = 0;
  let soon = 0;
  for (const it of byId.values()) {
    if (it.expires_at <= now) continue;
    active++;
    bytes += it.size;
    if (it.pw) prot++;
    if (it.expires_at - now < 86400000) soon++;
  }
  let activeKeys = 0;
  for (const k of records.keys.values()) if (k.paid_until > now) activeKeys++;
  const days = [];
  for (let i = 6; i >= 0; i--) {
    const key = new Date(now - i * 86400000).toISOString().slice(0, 10);
    const d = stats.daily[key] || { u: 0, d: 0, a: 0 };
    days.push({ date: key, uploads: d.u, downloads: d.d, ai_reads: d.a });
  }
  return {
    active_links: active,
    stored_bytes: bytes,
    protected_links: prot,
    expiring_24h: soon,
    active_api_keys: activeKeys,
    uploads_total: stats.uploads,
    downloads_total: stats.downloads,
    ai_reads_total: stats.ai_reads,
    bytes_uploaded_total: stats.bytes,
    counting_since: new Date(stats.since).toISOString(),
    storage: USE_GH ? "github" : "local",
    uptime_seconds: Math.floor((Date.now() - STARTED) / 1000),
    days,
  };
}

/* ---------- helpers ---------- */

const MIME = {
  txt: "text/plain", md: "text/markdown", json: "application/json", toml: "application/toml",
  yaml: "text/yaml", yml: "text/yaml", csv: "text/csv", xml: "application/xml",
  html: "text/html", css: "text/css", js: "text/javascript", log: "text/plain",
  png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp",
  svg: "image/svg+xml", pdf: "application/pdf", mp3: "audio/mpeg", wav: "audio/wav",
  ogg: "audio/ogg", mp4: "video/mp4", webm: "video/webm", zip: "application/zip",
  gz: "application/gzip", tar: "application/x-tar", apk: "application/vnd.android.package-archive",
};

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function fmtSize(n) {
  if (n < 1024) return n + " B";
  const units = ["KB", "MB", "GB"];
  let i = -1;
  do {
    n /= 1024;
    i++;
  } while (n >= 1024 && i < 2);
  return n.toFixed(n < 10 ? 2 : 1) + " " + units[i];
}

function fmtLeft(ms) {
  const m = Math.max(0, Math.floor(ms / 60000));
  if (m < 60) return m + " min";
  const h = Math.floor(m / 60);
  if (h < 48) return h + " h";
  return Math.floor(h / 24) + " d";
}

const fmtIdr = (n) => "Rp" + String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ".");

function dh(v) {
  if (!v) return "";
  const s = Array.isArray(v) ? v[0] : v;
  try {
    return decodeURIComponent(s);
  } catch (e) {
    return String(s);
  }
}

function cleanName(s, fallback) {
  const n = String(s || "").replace(/[\\/\u0000-\u001f\u007f]/g, "_").trim().slice(0, 120);
  return n || fallback;
}

function disposition(type, name) {
  const ascii = name.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
  const star = encodeURIComponent(name).replace(/['()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  return type + '; filename="' + ascii + "\"; filename*=UTF-8''" + star;
}

function baseUrl(req) {
  if (cfg.base_url) return String(cfg.base_url).replace(/\/+$/, "");
  let proto = req.socket.encrypted ? "https" : "http";
  if (cfg.trust_proxy && req.headers["x-forwarded-proto"]) {
    proto = String(req.headers["x-forwarded-proto"]).split(",")[0].trim();
  }
  return proto + "://" + req.headers.host;
}

function clientIp(req) {
  if (cfg.trust_proxy && req.headers["x-forwarded-for"]) {
    return String(req.headers["x-forwarded-for"]).split(",")[0].trim();
  }
  return req.socket.remoteAddress || "unknown";
}

const hits = new Map();
const fails = new Map();
const usedTickets = new Map();

function limited(key, max) {
  const now = Date.now();
  let h = hits.get(key);
  if (!h || h.reset <= now) {
    h = { n: 0, reset: now + 3600000 };
    hits.set(key, h);
  }
  h.n++;
  return h.n > max;
}

function lockedOut(key) {
  const f = fails.get(key);
  return !!f && f.reset > Date.now() && f.n >= 10;
}

function recordFail(key) {
  const now = Date.now();
  let f = fails.get(key);
  if (!f || f.reset <= now) {
    f = { n: 0, reset: now + 900000 };
    fails.set(key, f);
  }
  f.n++;
}

function cleanLimiters() {
  const now = Date.now();
  for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
  for (const [k, v] of fails) if (v.reset <= now) fails.delete(k);
  for (const [k, v] of usedTickets) if (v <= now) usedTickets.delete(k);
}

function sniffText(file, size) {
  const fd = fs.openSync(file, "r");
  const buf = Buffer.alloc(Math.min(4096, size));
  fs.readSync(fd, buf, 0, buf.length, 0);
  fs.closeSync(fd);
  if (buf.includes(0)) return false;
  const s = buf.toString("utf8");
  let bad = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 0xfffd) bad++;
  return bad / Math.max(1, s.length) < 0.02;
}

function inlineMime(item) {
  if (item.is_text) return "text/plain; charset=utf-8";
  const m = item.mime;
  if (/^image\/(png|jpeg|gif|webp)$/.test(m) || m === "application/pdf" || /^(audio|video)\//.test(m)) return m;
  return null;
}

function readBody(req, max) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on("data", (c) => {
      n += c.length;
      if (n > max) {
        reject(new Error("too big"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

/* ---------- link passwords ---------- */

function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  return { salt: salt.toString("hex"), hash: crypto.scryptSync(pw, salt, 32).toString("hex") };
}

function verifyPw(item, pw) {
  const h = crypto.scryptSync(pw, Buffer.from(item.pw.salt, "hex"), 32);
  return crypto.timingSafeEqual(h, Buffer.from(item.pw.hash, "hex"));
}

function cookieFor(item) {
  return crypto.createHmac("sha256", COOKIE_KEY).update(item.id + ":" + item.pw.hash).digest("hex");
}

function parseCookies(req) {
  const out = {};
  String(req.headers.cookie || "").split(";").forEach((p) => {
    const i = p.indexOf("=");
    if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  });
  return out;
}

function access(req, u, item) {
  if (!item.pw) return "ok";
  const ck = parseCookies(req)["cl_" + item.id];
  if (ck && safeEq(ck, cookieFor(item))) return "ok";
  const given = u.searchParams.get("pw") || dh(req.headers["x-password"]);
  if (!given) return "denied";
  const key = clientIp(req) + ":" + item.id;
  if (lockedOut(key)) return "locked";
  if (verifyPw(item, given)) return "ok";
  recordFail(key);
  return "denied";
}

function gateFile(req, res, u, item) {
  const a = access(req, u, item);
  if (a === "ok") return true;
  if (a === "locked") text(res, 429, "Too many attempts. Try again later.\n");
  else text(res, 401, "Password required. Open /h/" + item.id + " to unlock this file.\n");
  return false;
}

function gateAi(req, res, u, item) {
  const a = access(req, u, item);
  if (a === "ok") return true;
  if (a === "locked") text(res, 429, "error: too many attempts, try again later\n");
  else text(res, 401, "error: password required. add the query parameter pw with the link password, or send the X-Password header\n");
  return false;
}

/* ---------- human tickets, API keys, browser detection ---------- */

function makeTicket() {
  const body = Buffer.from(JSON.stringify({ exp: Date.now() + 600000, n: randId(12) })).toString("base64url");
  return body + "." + crypto.createHmac("sha256", COOKIE_KEY).update(body).digest("base64url");
}

function useTicket(ticket) {
  const i = ticket.indexOf(".");
  if (i < 1) return false;
  const body = ticket.slice(0, i);
  const sig = crypto.createHmac("sha256", COOKIE_KEY).update(body).digest("base64url");
  if (!safeEq(sig, ticket.slice(i + 1))) return false;
  let d;
  try {
    d = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch (e) {
    return false;
  }
  if (!d || d.exp < Date.now() || usedTickets.has(d.n)) return false;
  usedTickets.set(d.n, d.exp);
  return true;
}

function allowedOrigins(req) {
  const set = new Set(String(cfg.allowed_origins || "").split(",").map((s) => s.trim()).filter(Boolean));
  set.add(baseUrl(req));
  return set;
}

function fromBrowser(req) {
  const origin = req.headers.origin;
  if (origin) return allowedOrigins(req).has(origin);
  return req.headers["sec-fetch-site"] === "same-origin";
}

function apiKeyFrom(req) {
  const a = String(req.headers.authorization || "");
  if (/^Bearer\s+/i.test(a)) return a.replace(/^Bearer\s+/i, "").trim();
  return String(req.headers["x-api-key"] || "").trim();
}

function authKey(req) {
  const k = apiKeyFrom(req);
  return k ? keysByHash.get(sha256hex(k)) || null : null;
}

const AI_UA = /claude|anthropic|chatgpt|openai|gptbot|oai-|perplexity|gemini|google-extended|cohere|mistral|deepseek|meta-external|bytespider|python-requests|curl|wget|httpx|node-fetch|axios|go-http-client|okhttp|aiohttp|undici|libwww/i;

function isBrowser(req) {
  const h = req.headers;
  if (h["sec-fetch-mode"] || h["sec-fetch-dest"] || h["sec-fetch-site"]) return true;
  const ua = String(h["user-agent"] || "");
  if (AI_UA.test(ua)) return false;
  return /^Mozilla\/5\.0/.test(ua) && /(Chrome|Safari|Firefox|Edg|OPR|SamsungBrowser)\//.test(ua) && String(h.accept || "").includes("text/html");
}

/* ---------- responses ---------- */

function send(res, status, type, body, extra) {
  res.writeHead(status, Object.assign({
    "Content-Type": type,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  }, extra || {}));
  res.end(body);
}

const text = (res, status, body) => send(res, status, "text/plain; charset=utf-8", body);
const json = (res, status, obj) => send(res, status, "application/json; charset=utf-8", JSON.stringify(obj));
const html = (res, status, body) => send(res, status, "text/html; charset=utf-8", body, { "X-Frame-Options": "DENY" });

function wantsText(req) {
  return String(req.headers["x-format"] || "").toLowerCase() === "text";
}

function fail(req, res, status, msg) {
  if (wantsText(req)) return text(res, status, "error: " + msg + "\n");
  return json(res, status, { error: msg });
}

function earlyFail(req, res, status, msg) {
  res.setHeader("Connection", "close");
  return fail(req, res, status, msg);
}

function notFound(res) {
  html(res, 404, layout("Not found", '<div class="card center"><h2>Not found</h2><p class="mut">This link does not exist or has expired.</p><a class="btn primary" href="/">Back to Clouder</a></div>'));
}

function serveBlob(req, res, item, mime, dispType) {
  const total = item.size;
  let start = 0;
  let end = total - 1;
  let status = 200;
  const range = req.headers.range;
  if (range) {
    const m = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (m && (m[1] !== "" || m[2] !== "")) {
      if (m[1] === "") {
        start = Math.max(0, total - Number(m[2]));
      } else {
        start = Number(m[1]);
        if (m[2] !== "") end = Math.min(end, Number(m[2]));
      }
      if (start > end || start >= total) {
        res.writeHead(416, { "Content-Range": "bytes */" + total });
        return res.end();
      }
      status = 206;
    }
  }
  const headers = {
    "Content-Type": mime,
    "Content-Length": end - start + 1,
    "Content-Disposition": disposition(dispType, item.name),
    "Accept-Ranges": "bytes",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  };
  if (status === 206) headers["Content-Range"] = "bytes " + start + "-" + end + "/" + total;
  res.writeHead(status, headers);
  if (start === 0 && dispType === "attachment") {
    item.downloads++;
    persist(item);
    bump("downloads");
  }
  pipeline(fs.createReadStream(blobPath(item.id), { start, end }), res, () => {});
}

/* ---------- upload / ticket / delete / unlock ---------- */

function handleTicket(req, res) {
  if (!fromBrowser(req)) return fail(req, res, 403, "Upload tickets are issued to the web page only");
  if (limited("t:" + clientIp(req), 60)) return fail(req, res, 429, "Too many requests");
  json(res, 200, { ticket: makeTicket(), expires_in: 600 });
}

function handleUpload(req, res) {
  const h = req.headers;
  const ip = clientIp(req);
  const base = baseUrl(req);
  const kind = String(h["x-kind"] || "file").toLowerCase() === "text" ? "text" : "file";
  let textKb = cfg.max_text_kb;

  if (apiKeyFrom(req)) {
    const rec = authKey(req);
    if (!rec) return earlyFail(req, res, 401, "Invalid API key");
    if (rec.paid_until <= Date.now()) return earlyFail(req, res, 402, "API key expired. Renew at " + base + "/api-access");
    if (limited("k:" + rec.id, cfg.api_rate_limit_per_hour)) return earlyFail(req, res, 429, "API rate limit exceeded");
    if (kind === "file") return earlyFail(req, res, 403, "File upload is for humans only. Use the web page.");
    textKb = cfg.api_max_text_kb;
  } else if (h["x-ticket"]) {
    if (!useTicket(String(h["x-ticket"]))) return earlyFail(req, res, 403, "Invalid or expired upload ticket. Reload the page.");
    if (limited("h:" + ip, cfg.rate_limit_per_hour)) return earlyFail(req, res, 429, "Rate limit exceeded. Try again later.");
  } else {
    if (!cfg.api_free) {
      return earlyFail(req, res, 401, "API key required (" + fmtIdr(cfg.api_price_idr) + " per " + cfg.api_days + " days). Get one at " + base + "/api-access, or upload from the web page.");
    }
    if (kind === "file") return earlyFail(req, res, 403, "File upload is for humans only. Use the web page.");
    if (limited("a:" + ip, cfg.rate_limit_per_hour)) return earlyFail(req, res, 429, "Rate limit exceeded. Try again later.");
    textKb = cfg.max_text_kb;
  }

  const limit = kind === "text" ? textKb * 1024 : FILE_MB * 1048576;
  const declared = Number(h["content-length"]);
  if (Number.isFinite(declared) && declared > limit) {
    return earlyFail(req, res, 413, "Payload too large (max " + fmtSize(limit) + ")");
  }

  const pw = dh(h["x-password"]);
  if (pw && (pw.length < 4 || pw.length > 128)) return earlyFail(req, res, 400, "Password must be 4 to 128 characters");
  const pwData = pw ? hashPw(pw) : null;

  const name = cleanName(dh(h["x-name"]), kind === "text" ? "text.txt" : "file.bin");
  const prompt = dh(h["x-prompt"]).replace(/\r/g, "").trim().slice(0, 1000);
  let hours = Math.floor(Number(h["x-expiry"]));
  if (!Number.isFinite(hours) || hours < 1) hours = cfg.default_expiry_hours;
  hours = Math.min(hours, cfg.max_expiry_hours);

  const id = freshId(byId, 8);
  const aid = freshId(byAid, 24);
  const token = crypto.randomBytes(16).toString("hex");
  const tmp = path.join(DATA, id + ".part");
  const hash = crypto.createHash("sha256");
  let size = 0;
  let nl = 0;
  let last = -1;

  const meter = new Transform({
    transform(chunk, enc, cb) {
      size += chunk.length;
      if (size > limit) return cb(new Error("LIMIT"));
      hash.update(chunk);
      let i = -1;
      while ((i = chunk.indexOf(10, i + 1)) !== -1) nl++;
      last = chunk[chunk.length - 1];
      cb(null, chunk);
    },
  });

  pipeline(req, meter, fs.createWriteStream(tmp), (err) => {
    if (err) {
      fs.unlink(tmp, () => {});
      if (!res.headersSent && !res.destroyed) {
        const tooBig = err.message === "LIMIT";
        fail(req, res, tooBig ? 413 : 400, tooBig ? "Payload too large" : "Upload failed");
      }
      return;
    }
    if (size === 0) {
      fs.unlink(tmp, () => {});
      return fail(req, res, 400, "Empty body");
    }
    fs.rename(tmp, blobPath(id), (e) => {
      if (e) return fail(req, res, 500, "Could not store file");

      const ext = path.extname(name).slice(1).toLowerCase();
      const isText = kind === "text" ? true : sniffText(blobPath(id), size);
      const mime = kind === "text"
        ? "text/plain; charset=utf-8"
        : MIME[ext] || (isText ? "text/plain; charset=utf-8" : "application/octet-stream");

      const item = {
        id,
        aid,
        name,
        kind,
        mime,
        is_text: isText,
        size,
        lines: isText ? nl + (last !== 10 ? 1 : 0) : 0,
        sha256: hash.digest("hex"),
        prompt,
        pw: pwData,
        gh: null,
        created_at: Date.now(),
        expires_at: Date.now() + hours * 3600000,
        downloads: 0,
        token_hash: sha256hex(token),
      };

      const finish = () => {
        byId.set(id, item);
        byAid.set(aid, item);
        persist(item);
        bump("uploads");
        bump("bytes", size);

        const out = {
          id,
          human: base + "/h/" + id,
          ai: base + "/a/" + aid,
          download: base + "/d/" + id,
          ai_raw: base + "/a/" + aid + "/raw",
          check: base + "/c/" + id,
          delete_url: base + "/api/delete/" + id,
          delete_token: token,
          expires_at: new Date(item.expires_at).toISOString(),
          size,
          sha256: item.sha256,
          protected: !!pwData,
        };
        if (pwData) out.ai_with_pw = base + "/a/" + aid + "?pw=" + encodeURIComponent(pw);
        if (wantsText(req)) {
          text(res, 200, Object.entries(out).map(([k, v]) => k + ": " + v).join("\n") + "\n");
        } else {
          json(res, 200, out);
        }
      };

      if (USE_GH) {
        pushItem(item).then(finish, (err2) => {
          console.error("Clouder: GitHub push failed: " + err2.message);
          fs.unlink(blobPath(id), () => {});
          fail(req, res, 502, "Storage backend failed");
        });
      } else {
        finish();
      }
    });
  });
}

function handleDelete(req, res, id) {
  const item = lookup(byId, id);
  if (!item) return fail(req, res, 404, "Not found");
  const given = Buffer.from(sha256hex(String(req.headers["x-token"] || "")), "hex");
  const real = Buffer.from(item.token_hash, "hex");
  if (!crypto.timingSafeEqual(given, real)) return fail(req, res, 403, "Invalid token");
  removeItem(item);
  json(res, 200, { deleted: true });
}

function handleUnlock(req, res, item) {
  readBody(req, 4096).then((body) => {
    if (!item.pw) {
      res.writeHead(303, { Location: "/h/" + item.id });
      return res.end();
    }
    const key = clientIp(req) + ":" + item.id;
    if (lockedOut(key)) return html(res, 429, unlockPage(item, "Too many attempts. Try again in a few minutes."));
    const pw = new URLSearchParams(body).get("pw") || "";
    if (!pw || !verifyPw(item, pw)) {
      recordFail(key);
      return html(res, 401, unlockPage(item, "Wrong password."));
    }
    const secure = req.socket.encrypted || (cfg.trust_proxy && String(req.headers["x-forwarded-proto"] || "").startsWith("https")) ? "; Secure" : "";
    const age = Math.max(60, Math.floor((item.expires_at - Date.now()) / 1000));
    res.writeHead(303, {
      Location: "/h/" + item.id,
      "Set-Cookie": "cl_" + item.id + "=" + cookieFor(item) + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=" + age + secure,
      "Cache-Control": "no-store",
    });
    res.end();
  }).catch(() => text(res, 400, "Bad request\n"));
}

/* ---------- public config and API key info ---------- */

function publicConfig() {
  return {
    max_file_mb: FILE_MB,
    max_text_kb: cfg.max_text_kb,
    api_max_text_kb: cfg.api_max_text_kb,
    max_expiry_hours: cfg.max_expiry_hours,
    default_expiry_hours: cfg.default_expiry_hours,
    price_idr: cfg.api_price_idr,
    days: cfg.api_days,
    api_rate_limit_per_hour: cfg.api_rate_limit_per_hour,
    contact: cfg.contact || "",
    api_free: cfg.api_free === true,
    rate_limit_per_hour: cfg.rate_limit_per_hour,
  };
}

function handleKeyInfo(req, res) {
  if (limited("c:" + clientIp(req), 120)) return fail(req, res, 429, "Too many requests");
  const rec = authKey(req);
  if (!rec) return fail(req, res, 401, "Invalid or missing API key");
  json(res, 200, {
    active: rec.paid_until > Date.now(),
    paid_until: rec.paid_until ? new Date(rec.paid_until).toISOString() : null,
    rate_limit_per_hour: cfg.api_rate_limit_per_hour,
    max_text_kb: cfg.api_max_text_kb,
  });
}

/* ---------- admin: manual API key management ---------- */

const ADMIN = process.env.ADMIN_TOKEN || "";
if (ADMIN && ADMIN.length < 16) fatal("ADMIN_TOKEN must be at least 16 characters.");

function adminOk(req, res) {
  if (!ADMIN) {
    fail(req, res, 503, "Admin is disabled. Set ADMIN_TOKEN.");
    return false;
  }
  if (limited("admin:" + clientIp(req), 120)) {
    fail(req, res, 429, "Too many requests");
    return false;
  }
  if (!safeEq(String(req.headers["x-admin-token"] || ""), ADMIN)) {
    fail(req, res, 403, "Invalid admin token");
    return false;
  }
  return true;
}

async function readJson(req, max) {
  const raw = await readBody(req, max);
  return raw.trim() ? JSON.parse(raw) : {};
}

function clampDays(v) {
  const d = Math.floor(Number(v === undefined ? cfg.api_days : v));
  return Number.isFinite(d) && d >= 1 && d <= 3650 ? d : null;
}

async function handleAdminCreate(req, res) {
  if (!adminOk(req, res)) return;
  let body;
  try {
    body = await readJson(req, 4096);
  } catch (e) {
    return fail(req, res, 400, "Bad request body");
  }
  const days = clampDays(body.days);
  if (days === null) return fail(req, res, 400, "days must be between 1 and 3650");

  const plain = "clk_" + crypto.randomBytes(24).toString("base64url");
  const key = {
    id: randId(10),
    hash: sha256hex(plain),
    note: String(body.note || "").slice(0, 120),
    created_at: Date.now(),
    paid_until: Date.now() + days * 86400000,
    applied: [],
  };
  try {
    await saveRecord("keys", key);
  } catch (e) {
    console.error("Clouder: could not save key: " + e.message);
    return fail(req, res, 500, "Could not save the key");
  }
  json(res, 200, { id: key.id, api_key: plain, paid_until: new Date(key.paid_until).toISOString() });
}

function handleAdminList(req, res) {
  if (!adminOk(req, res)) return;
  json(res, 200, {
    keys: [...records.keys.values()].map((k) => ({
      id: k.id,
      note: k.note || "",
      created_at: new Date(k.created_at).toISOString(),
      paid_until: new Date(k.paid_until).toISOString(),
      active: k.paid_until > Date.now(),
    })),
  });
}

async function handleAdminExtend(req, res, id) {
  if (!adminOk(req, res)) return;
  const key = records.keys.get(id);
  if (!key) return fail(req, res, 404, "Key not found");
  let body;
  try {
    body = await readJson(req, 4096);
  } catch (e) {
    return fail(req, res, 400, "Bad request body");
  }
  const days = clampDays(body.days);
  if (days === null) return fail(req, res, 400, "days must be between 1 and 3650");

  const prev = key.paid_until;
  key.paid_until = Math.max(Date.now(), key.paid_until) + days * 86400000;
  try {
    await saveRecord("keys", key);
  } catch (e) {
    key.paid_until = prev;
    console.error("Clouder: could not extend key: " + e.message);
    return fail(req, res, 500, "Could not save the key");
  }
  json(res, 200, { id: key.id, paid_until: new Date(key.paid_until).toISOString() });
}

async function handleAdminDelete(req, res, id) {
  if (!adminOk(req, res)) return;
  if (!records.keys.has(id)) return fail(req, res, 404, "Key not found");
  try {
    await deleteRecord("keys", id);
  } catch (e) {
    console.error("Clouder: could not delete key: " + e.message);
    return fail(req, res, 500, "Could not delete the key");
  }
  json(res, 200, { deleted: true });
}

/* ---------- AI view / check ---------- */

function metaLine(item) {
  return (
    "clouder/1 name=" + JSON.stringify(item.name) +
    " type=" + (item.is_text ? "text" : "binary") +
    " mime=" + item.mime.split(";")[0] +
    " size=" + item.size +
    (item.is_text ? " lines=" + item.lines : "") +
    " sha=" + item.sha256.slice(0, 12) +
    " exp=" + new Date(item.expires_at).toISOString().slice(0, 16) + "Z"
  );
}

function aiMeta(req, res, item) {
  const base = baseUrl(req);
  const lines = [
    metaLine(item),
    "sha256: " + item.sha256,
    "downloads: " + item.downloads,
    "view: " + base + "/a/" + item.aid,
    "raw: " + base + "/a/" + item.aid + "/raw",
  ];
  if (item.prompt) lines.push("prompt: " + item.prompt.replace(/\n+/g, " | "));
  text(res, 200, lines.join("\n") + "\n");
}

function aiView(req, res, item, u) {
  bump("ai_reads");
  const out = [metaLine(item)];
  if (item.prompt) out.push("prompt: " + item.prompt.replace(/\n+/g, " | "));
  out.push("use: ?lines=A-B ?head=N ?tail=N ?grep=TEXT /raw /meta", "---");

  if (!item.is_text) {
    out.push("[binary file, content not shown. fetch /a/" + item.aid + "/raw]");
    return text(res, 200, out.join("\n") + "\n");
  }
  if (item.size > cfg.ai_scan_mb * 1048576) {
    out.push("[file too large for text view (" + fmtSize(item.size) + "). fetch /a/" + item.aid + "/raw with a Range header]");
    return text(res, 200, out.join("\n") + "\n");
  }

  const all = fs.readFileSync(blobPath(item.id), "utf8").split(/\r?\n/);
  if (all.length && all[all.length - 1] === "") all.pop();
  const total = all.length;
  const q = u.searchParams;
  const posInt = (v) => {
    const n = parseInt(v, 10);
    return Number.isFinite(n) && n > 0 ? n : null;
  };

  let sel = null;
  if (q.has("lines")) {
    const m = /^(\d+)-(\d+)$/.exec(q.get("lines") || "");
    if (m) {
      const a = Math.max(1, Number(m[1]));
      const b = Math.min(total, Number(m[2]));
      sel = [];
      for (let i = a; i <= b; i++) sel.push([i, all[i - 1]]);
    }
  } else if (q.has("head")) {
    const n = posInt(q.get("head")) || 20;
    sel = all.slice(0, n).map((l, i) => [i + 1, l]);
  } else if (q.has("tail")) {
    const n = posInt(q.get("tail")) || 20;
    const s = Math.max(0, total - n);
    sel = all.slice(s).map((l, i) => [s + i + 1, l]);
  } else if (q.has("grep")) {
    const needle = (q.get("grep") || "").toLowerCase();
    sel = [];
    if (needle) all.forEach((l, i) => { if (l.toLowerCase().includes(needle)) sel.push([i + 1, l]); });
  }

  const numbered = sel !== null;
  const rows = numbered ? sel : all.map((l, i) => [i + 1, l]);
  const budget = cfg.ai_max_kb * 1024;
  let used = 0;
  const body = [];
  for (const [no, l] of rows) {
    const row = (numbered ? no + ": " + l : l).slice(0, budget);
    const b = Buffer.byteLength(row) + 1;
    if (used + b > budget && body.length > 0) break;
    body.push(row);
    used += b;
  }
  if (rows.length === 0) body.push("[no matching lines]");
  out.push(body.join("\n"));
  if (body.length < rows.length) {
    out.push("[truncated: showed " + body.length + " of " + rows.length + " lines. narrow with ?lines=A-B or ?grep=TEXT]");
  }
  text(res, 200, out.join("\n") + "\n");
}

function handleCheck(req, res, u, item) {
  if (access(req, u, item) !== "ok") return json(res, 200, { ok: true, protected: true });
  const out = {
    ok: true,
    protected: !!item.pw,
    name: item.name,
    type: item.is_text ? "text" : "binary",
    mime: item.mime.split(";")[0],
    size: item.size,
    lines: item.lines,
    sha256: item.sha256,
    created_at: new Date(item.created_at).toISOString(),
    expires_at: new Date(item.expires_at).toISOString(),
    downloads: item.downloads,
  };
  const want = u.searchParams.get("sha256");
  if (want) out.sha256_match = want.trim().toLowerCase() === item.sha256;
  json(res, 200, out);
}

/* ---------- docs ---------- */

function docsText(base) {
  return [
    "Clouder API",
    "Base URL: " + base,
    "",
    "WHO CAN DO WHAT",
    "  Web page (free, no account): upload text and files.",
    "  API with a key (" + fmtIdr(cfg.api_price_idr) + " per " + cfg.api_days + " days): upload text only. File upload is for humans only.",
    "  Reading AI links is free and needs no key.",
    "  Buy or renew a key at " + base + "/api-access",
    "",
    "UPLOAD TEXT WITH AN API KEY (raw request body, no multipart)",
    '  curl -H "Authorization: Bearer $CLOUDER_KEY" -H "X-Kind: text" -H "X-Format: text" -H "X-Name: notes.md" -H "X-Prompt: Summarize this file" -H "X-Expiry: 24" -H "X-Password: my-password" --data-binary @notes.md ' + base + "/api/upload",
    "  X-Kind      text (the only kind allowed with an API key)",
    "  X-Name      file name, URL-encode non-ASCII characters",
    "  X-Prompt    instruction shown on the AI link (max 1000 characters)",
    "  X-Expiry    hours until deletion (default " + cfg.default_expiry_hours + ", max " + cfg.max_expiry_hours + ")",
    "  X-Password  optional, 4 to 128 characters",
    "  X-Format    text for plain-text output, otherwise JSON",
    "  Limits with a key: text " + cfg.api_max_text_kb + " KB, " + cfg.api_rate_limit_per_hour + " requests per hour",
    "",
    "RESPONSE FIELDS",
    "  human, ai, ai_with_pw, download, ai_raw, check, delete_url, delete_token, expires_at, size, sha256, protected",
    "",
    "LINKS",
    "  /h/ID          human page: preview, download, copy buttons",
    "  /d/ID          download",
    "  /v/ID          view inline (images, PDF, audio, video, text)",
    "  /c/ID          check, returns JSON. Add ?sha256=HASH to verify a download",
    "  /a/AID         AI view: plain text, one metadata line, the prompt, then the content",
    "  /a/AID/meta    metadata only",
    "  /a/AID/raw     raw bytes",
    "  AI links are for AI readers. Browsers are refused on /a/ links.",
    "",
    "AI VIEW OPTIONS (save tokens, read only what is needed)",
    "  ?lines=A-B  ?head=N  ?tail=N  ?grep=TEXT",
    "  Join options with &, for example /a/AID?pw=my-password&grep=error",
    "",
    "PASSWORD PROTECTED LINKS",
    "  Add ?pw=PASSWORD to /a, /d, /v and /c URLs, or send the X-Password header.",
    "  Browsers unlock /h/ID with a form.",
    "",
    "KEY STATUS",
    '  curl -H "Authorization: Bearer $CLOUDER_KEY" ' + base + "/api/key",
    "",
    "DELETE",
    '  curl -X DELETE -H "X-Token: DELETE_TOKEN" ' + base + "/api/delete/ID",
    "",
    "STATS",
    "  /stats page, /api/stats JSON",
    "",
  ].join("\n");
}

/* ---------- pages ---------- */

function layout(title, body) {
  return '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">' +
    '<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex,nofollow">' +
    "<title>" + esc(title) + " · Clouder</title>" +
    '<link rel="icon" href="/favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="/style.css"></head>' +
    '<body><div class="wrap"><header class="topbar" id="topbar"></header>' + body +
    '<footer class="foot">Clouder · share files and text without an account</footer></div>' +
    '<script src="/common.js"></script></body></html>';
}

function unlockPage(item, error) {
  return layout("Protected link",
    '<div class="card center"><h2>Password required</h2><p class="mut">This link is password protected.</p>' +
    (error ? '<p class="err">' + esc(error) + "</p>" : "") +
    '<form method="POST" action="/h/' + item.id + '/unlock">' +
    '<input type="password" name="pw" placeholder="Password" autocomplete="current-password" autofocus required maxlength="128">' +
    '<button class="primary big" type="submit">Unlock</button></form></div>');
}

function aiBlockedPage() {
  return layout("AI link",
    '<div class="card center"><h2>This link is for AI</h2>' +
    '<p class="mut">Clouder AI links are compact plain text meant to be read by an AI assistant, not in a browser. Ask the sender for the human link instead.</p>' +
    '<a class="btn primary" href="/">Go to Clouder</a></div>');
}

const linkbox = (tag, cls, value) =>
  '<div class="linkbox"><span class="tag ' + cls + '">' + tag + '</span><input readonly value="' + esc(value) +
  '" onfocus="this.select()"><button type="button" data-copy="' + esc(value) + '">Copy</button></div>';

function itemPage(req, item) {
  const base = baseUrl(req);
  const human = base + "/h/" + item.id;
  const ai = base + "/a/" + item.aid;
  const snippet = item.pw
    ? "Read " + ai + " (plain text, token-optimized). It is password protected: add the query parameter pw with the link password. Join options with &: lines=A-B, head=N, tail=N or grep=TEXT to read only what you need."
    : "Read " + ai + " (plain text, token-optimized). Use ?lines=A-B, ?head=N, ?tail=N or ?grep=TEXT to read only what you need.";
  const m = item.mime;

  let preview = "";
  if (item.is_text) {
    preview = item.size <= 1048576
      ? "<pre>" + esc(fs.readFileSync(blobPath(item.id), "utf8")) + "</pre>"
      : '<p class="mut">Too large to preview. Use Download.</p>';
  } else if (/^image\/(png|jpeg|gif|webp)$/.test(m)) {
    preview = '<img class="pv" src="/v/' + item.id + '" alt="">';
  } else if (/^video\//.test(m)) {
    preview = '<video class="pv" controls preload="metadata" src="/v/' + item.id + '"></video>';
  } else if (/^audio\//.test(m)) {
    preview = '<audio controls preload="metadata" src="/v/' + item.id + '" style="width:100%"></audio>';
  } else if (m === "application/pdf") {
    preview = '<p class="mut">PDF file. Use Open to view it in your browser.</p>';
  } else {
    preview = '<p class="mut">No preview for this file type.</p>';
  }

  const canOpen = inlineMime(item) !== null;
  const body =
    '<div class="card"><h2>' + esc(item.name) + "</h2>" +
    '<div class="chips"><span class="chip">' + fmtSize(item.size) + "</span>" +
    '<span class="chip">' + esc(m.split(";")[0]) + "</span>" +
    (item.is_text ? '<span class="chip">' + item.lines + " lines</span>" : "") +
    (item.pw ? '<span class="chip">password protected</span>' : "") +
    '<span class="chip">expires in ' + fmtLeft(item.expires_at - Date.now()) + "</span>" +
    '<span class="chip">' + item.downloads + " downloads</span></div>" +
    '<div class="actions"><a class="btn primary" href="/d/' + item.id + '">Download</a>' +
    (canOpen ? '<a class="btn" href="/v/' + item.id + '" target="_blank" rel="noopener">Open</a>' : "") +
    '<a class="btn" href="/c/' + item.id + '" target="_blank" rel="noopener">Check</a></div>' +
    '<div class="field" style="margin-top:14px"><label>SHA-256</label><div class="copy"><input readonly value="' + esc(item.sha256) +
    '" onfocus="this.select()"><button type="button" data-copy="' + esc(item.sha256) + '">Copy</button></div></div></div>' +
    (item.prompt ? '<div class="card"><label class="mut small">Prompt for AI</label><pre>' + esc(item.prompt) + "</pre></div>" : "") +
    '<div class="card">' + linkbox("Human", "human", human) + linkbox("AI", "ai", ai) +
    '<div class="field"><label>Ready-to-paste instruction for an AI</label><div class="copy"><input readonly value="' + esc(snippet) +
    '" onfocus="this.select()"><button type="button" data-copy="' + esc(snippet) + '">Copy</button></div></div></div>' +
    '<div class="card">' + preview + "</div>";

  return layout(item.name, body);
}

function statsPage() {
  const s = computeStats();
  const tile = (label, value) => '<div class="tile"><b>' + esc(value) + "</b><span>" + esc(label) + "</span></div>";
  const max = Math.max(1, ...s.days.map((d) => Math.max(d.uploads, d.downloads, d.ai_reads)));
  const bar = (cls, n) => '<i class="b ' + cls + '" style="width:' + (n ? Math.max(2, Math.round((n / max) * 85)) : 0) + '%"><em>' + (n || "") + "</em></i>";
  const rows = s.days.map((d) =>
    '<div class="day"><span class="mut">' + d.date.slice(5) + '</span><div class="stack">' +
    bar("up", d.uploads) + bar("dl", d.downloads) + bar("ai", d.ai_reads) + "</div></div>").join("");

  const body =
    '<div class="card"><h2>Server stats</h2><div class="tiles" style="margin-top:12px">' +
    tile("Active links", s.active_links) +
    tile("Stored now", fmtSize(s.stored_bytes)) +
    tile("Password protected", s.protected_links) +
    tile("Expiring in 24 h", s.expiring_24h) +
    tile("Active API keys", s.active_api_keys) +
    tile("Uploads (total)", s.uploads_total) +
    tile("Downloads (total)", s.downloads_total) +
    tile("AI reads (total)", s.ai_reads_total) +
    tile("Uploaded (total)", fmtSize(s.bytes_uploaded_total)) +
    tile("Storage", s.storage === "github" ? "GitHub (encrypted)" : "Local disk") +
    tile("Uptime", fmtLeft(s.uptime_seconds * 1000)) +
    '</div><p class="mut small">Totals count since ' + esc(s.counting_since.slice(0, 10)) + ".</p></div>" +
    '<div class="card"><h2>Last 7 days</h2><div class="chips"><span class="chip">blue: uploads</span><span class="chip">green: downloads</span><span class="chip">amber: AI reads</span></div>' + rows + "</div>";

  return layout("Stats", body);
}

/* ---------- static files ---------- */

const STATIC_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};
const PAGES = { "api-access": "api-access.html", billing: "billing.html" };
const staticFiles = new Map();

function loadStatic() {
  const dir = path.join(ROOT, "web");
  let names = [];
  try {
    names = fs.readdirSync(dir);
  } catch (e) {
    fatal("the web/ folder was not found next to server.js");
  }
  for (const f of names) {
    const type = STATIC_TYPES[path.extname(f).toLowerCase()];
    if (type) staticFiles.set(f, { type, buf: fs.readFileSync(path.join(dir, f)) });
  }
  for (const need of ["index.html", "style.css", "common.js", "favicon.svg"]) {
    if (!staticFiles.has(need)) fatal("web/" + need + " is missing");
  }
}

/* ---------- router ---------- */

function route(req, res) {
  const u = new URL(req.url, "http://local");
  const p = u.pathname.split("/").filter(Boolean);
  const m = req.method;

  if (p[0] !== "a") {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "X-Kind,X-Name,X-Prompt,X-Expiry,X-Password,X-Token,X-Ticket,X-Api-Key,X-Admin-Token,Authorization,X-Format,Content-Type,Range");
    res.setHeader("Access-Control-Expose-Headers", "Content-Length,Content-Range,Content-Disposition");
  }

  if (m === "OPTIONS") {
    res.writeHead(204);
    return res.end();
  }

  if (p[0] === "favicon.ico") {
    res.writeHead(302, { Location: "/favicon.svg" });
    return res.end();
  }
  if (p[0] === "robots.txt") return text(res, 200, "User-agent: *\nDisallow: /\n");
  if (p[0] === "llms.txt") return text(res, 200, docsText(baseUrl(req)));
  if (p[0] === "docs") return html(res, 200, layout("API docs", '<div class="card"><h2>API docs</h2><pre style="max-height:none;margin-top:12px">' + esc(docsText(baseUrl(req))) + "</pre></div>"));
  if (p[0] === "stats") return html(res, 200, statsPage());

  if (p[0] === "api") {
    if (p[1] === "config" && m === "GET") return json(res, 200, publicConfig());
    if (p[1] === "ticket" && m === "POST") return handleTicket(req, res);
    if (p[1] === "upload" && m === "POST") return handleUpload(req, res);
    if (p[1] === "delete" && p[2] && (m === "DELETE" || m === "POST")) return handleDelete(req, res, p[2]);
    if (p[1] === "stats" && m === "GET") return json(res, 200, computeStats());
    if (p[1] === "key" && m === "GET") return handleKeyInfo(req, res);
    if (p[1] === "admin" && p[2] === "keys") {
      if (!p[3] && m === "POST") return handleAdminCreate(req, res);
      if (!p[3] && m === "GET") return handleAdminList(req, res);
      if (p[3] && p[4] === "extend" && m === "POST") return handleAdminExtend(req, res, p[3]);
      if (p[3] && !p[4] && m === "DELETE") return handleAdminDelete(req, res, p[3]);
    }
    return fail(req, res, 404, "Unknown API route");
  }

  if (p[0] === "h" && p[1] && p[2] === "unlock" && m === "POST") {
    const item = lookup(byId, p[1]);
    return item ? handleUnlock(req, res, item) : notFound(res);
  }

  if ((m === "GET" || m === "HEAD") && p.length <= 1) {
    const name = p.length === 0 ? "index.html" : PAGES[p[0]] || p[0];
    const f = staticFiles.get(name);
    if (f && (p.length === 0 || PAGES[p[0]] || !name.endsWith(".html"))) {
      return send(res, 200, f.type, f.buf, { "Cache-Control": "public, max-age=300" });
    }
  }

  if (m !== "GET" && m !== "HEAD") return fail(req, res, 405, "Method not allowed");

  if (p[0] === "h" && p[1]) {
    const item = lookup(byId, p[1]);
    if (!item) return notFound(res);
    const a = access(req, u, item);
    if (a === "locked") return html(res, 429, unlockPage(item, "Too many attempts. Try again in a few minutes."));
    if (a !== "ok") return html(res, 401, unlockPage(item, ""));
    const needs = item.is_text && item.size <= 1048576;
    return needs ? needBlob(res, item, () => html(res, 200, itemPage(req, item))) : html(res, 200, itemPage(req, item));
  }

  if (p[0] === "d" && p[1]) {
    const item = lookup(byId, p[1]);
    if (!item) return notFound(res);
    if (!gateFile(req, res, u, item)) return;
    return needBlob(res, item, () => serveBlob(req, res, item, item.mime, "attachment"));
  }

  if (p[0] === "v" && p[1]) {
    const item = lookup(byId, p[1]);
    if (!item) return notFound(res);
    if (!gateFile(req, res, u, item)) return;
    const mime = inlineMime(item);
    return needBlob(res, item, () => (mime ? serveBlob(req, res, item, mime, "inline") : serveBlob(req, res, item, item.mime, "attachment")));
  }

  if (p[0] === "c" && p[1]) {
    const item = lookup(byId, p[1]);
    return item ? handleCheck(req, res, u, item) : fail(req, res, 404, "Not found");
  }

  if (p[0] === "a" && p[1]) {
    if (isBrowser(req)) return html(res, 403, aiBlockedPage());
    const item = lookup(byAid, p[1]);
    if (!item) return text(res, 404, "error: not found or expired\n");
    if (!gateAi(req, res, u, item)) return;
    if (p[2] === "meta") return aiMeta(req, res, item);
    if (p[2] === "raw") return needBlob(res, item, () => serveBlob(req, res, item, item.is_text ? "text/plain; charset=utf-8" : item.mime, "attachment"));
    if (!p[2]) {
      const needs = item.is_text && item.size <= cfg.ai_scan_mb * 1048576;
      return needs ? needBlob(res, item, () => aiView(req, res, item, u)) : aiView(req, res, item, u);
    }
  }

  notFound(res);
}

/* ---------- start ---------- */

async function main() {
  loadStatic();
  loadAll();
  loadRecords();
  if (USE_GH) {
    console.log("Clouder: connecting to GitHub " + cfg.github_owner + "/" + cfg.github_repo + " ...");
    try {
      await restoreFromGithub();
    } catch (e) {
      fatal("GitHub restore failed: " + e.message);
    }
  }
  sweep();
  setInterval(() => {
    sweep();
    cleanLimiters();
  }, 600000).unref();

  const handler = (req, res) => {
    try {
      route(req, res);
    } catch (e) {
      console.error(e);
      if (!res.headersSent) text(res, 500, "Internal error\n");
      else res.end();
    }
  };

  const tls = cfg.tls_cert && cfg.tls_key;
  const server = tls
    ? https.createServer({ cert: fs.readFileSync(cfg.tls_cert), key: fs.readFileSync(cfg.tls_key) }, handler)
    : http.createServer(handler);

  server.listen(cfg.port, cfg.host, () => {
        console.log("Clouder running on " + (tls ? "https" : "http") + "://" + (cfg.host === "0.0.0.0" ? "localhost" : cfg.host) + ":" + cfg.port + " (storage: " + cfg.storage + ", admin: " + (ADMIN ? "on" : "off") + ")");
  });
}

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    flushStats();
    process.exit(0);
  });
}

main();