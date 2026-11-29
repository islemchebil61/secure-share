// Secure Share - server
// The server stores ONLY encrypted bytes. It never sees the file, the file name,
// the encryption key, or the password. Keys live in the URL fragment (#...),
// which browsers never send to the server.

const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const GITHUB_TOKEN = "ghp_1234567890abcdef1234567890abcdef1234"; // FAKE secret for the Gitleaks test

const client = require('prom-client');

const PORT = process.env.PORT || 3000;
// Metrics live on a SEPARATE port that is never exposed to the internet.
// Locally it listens on 127.0.0.1 only; in Docker, Prometheus reaches it on the internal network.
const METRICS_PORT = Number(process.env.METRICS_PORT || 9091);
const METRICS_HOST = process.env.METRICS_HOST || '127.0.0.1';
const MAX_FILE_MB = Number(process.env.MAX_FILE_MB || 100);
const MAX_EXPIRY_SECONDS = 7 * 24 * 3600; // 7 days
const MAX_DOWNLOADS = 100;

const DATA_DIR = path.join(__dirname, 'data');
const FILES_DIR = path.join(DATA_DIR, 'files');
const META_DIR = path.join(DATA_DIR, 'meta');
fs.mkdirSync(FILES_DIR, { recursive: true });
fs.mkdirSync(META_DIR, { recursive: true });

const app = express();
app.disable('x-powered-by');
// Trust only a proxy running on this same machine (Caddy, a tunnel...), so rate
// limiting sees the visitor's real IP. Never trusts headers from the internet.
app.set('trust proxy', 'loopback');

// ---------- Metrics (Prometheus) ----------
// Only counts and timings: never file names, IPs, IDs or keys.
const register = new client.Registry();
client.collectDefaultMetrics({ register, prefix: 'secureshare_' });

const m = {
  uploads: new client.Counter({ name: 'secureshare_uploads_total', help: 'Files uploaded', registers: [register] }),
  uploadBytes: new client.Counter({ name: 'secureshare_upload_bytes_total', help: 'Encrypted bytes received', registers: [register] }),
  downloads: new client.Counter({ name: 'secureshare_downloads_total', help: 'Files downloaded', registers: [register] }),
  deletes: new client.Counter({ name: 'secureshare_deletes_total', help: 'Files deleted', labelNames: ['reason'], registers: [register] }),
  rejected: new client.Counter({
    name: 'secureshare_rejected_requests_total',
    help: 'Requests blocked by a security check',
    labelNames: ['reason'],
    registers: [register],
  }),
  http: new client.Histogram({
    name: 'secureshare_http_request_duration_seconds',
    help: 'HTTP request duration',
    labelNames: ['method', 'route', 'status'],
    buckets: [0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
    registers: [register],
  }),
};
new client.Gauge({
  name: 'secureshare_files_stored',
  help: 'Encrypted files currently stored',
  registers: [register],
  async collect() {
    const names = await fsp.readdir(META_DIR).catch(() => []);
    this.set(names.filter((n) => n.endsWith('.json')).length);
  },
});
new client.Gauge({
  name: 'secureshare_storage_bytes',
  help: 'Disk space used by encrypted files',
  registers: [register],
  async collect() {
    const names = await fsp.readdir(FILES_DIR).catch(() => []);
    let total = 0;
    for (const n of names) total += (await fsp.stat(path.join(FILES_DIR, n)).catch(() => ({ size: 0 }))).size;
    this.set(total);
  },
});

// Time every request. Route = the pattern (/api/file/:id), never the real ID.
app.use((req, res, next) => {
  const end = m.http.startTimer();
  res.on('finish', () => {
    let route = req.route ? req.baseUrl + req.route.path : 'static';
    if (res.statusCode === 404 && !req.route) route = 'not_found';
    end({ method: req.method, route, status: res.statusCode });
  });
  next();
});

// ---------- Security headers ----------
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'none'"],
        formAction: ["'self'"],
      },
    },
    referrerPolicy: { policy: 'no-referrer' }, // never leak share links via Referer
  })
);

// ---------- Rate limiting ----------
function limitHandler(req, res, next, options) {
  m.rejected.inc({ reason: 'rate_limited' });
  res.status(options.statusCode).json({ error: 'Too many requests, try again later' });
}
const uploadLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false, handler: limitHandler });
const apiLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false, handler: limitHandler });
app.use('/api/', apiLimiter);

// ---------- Helpers ----------
const ID_RE = /^[A-Za-z0-9_-]{22}$/; // 16 random bytes, base64url

function newId() {
  return crypto.randomBytes(16).toString('base64url');
}
function sha256(s) {
  return crypto.createHash('sha256').update(s).digest();
}
function filePath(id) {
  return path.join(FILES_DIR, id);
}
function metaPath(id) {
  return path.join(META_DIR, id + '.json');
}

async function readMeta(id) {
  if (!ID_RE.test(id)) return null;
  try {
    const meta = JSON.parse(await fsp.readFile(metaPath(id), 'utf8'));
    if (Date.now() > meta.expiresAt || meta.remainingDownloads <= 0) {
      await deleteFile(id);
      if (Date.now() > meta.expiresAt) m.deletes.inc({ reason: 'expired' });
      return null;
    }
    return meta;
  } catch {
    return null;
  }
}
async function writeMeta(id, meta) {
  const tmp = metaPath(id) + '.tmp';
  await fsp.writeFile(tmp, JSON.stringify(meta));
  await fsp.rename(tmp, metaPath(id)); // atomic replace
}
async function deleteFile(id) {
  await Promise.allSettled([fsp.unlink(filePath(id)), fsp.unlink(metaPath(id))]);
}

// Simple per-id lock so two simultaneous downloads can't both use the "last" download.
const locks = new Map();
async function withLock(id, fn) {
  while (locks.has(id)) await locks.get(id);
  let release;
  locks.set(id, new Promise((r) => (release = r)));
  try {
    return await fn();
  } finally {
    locks.delete(id);
    release();
  }
}

// ---------- API ----------

function reject(res, status, reason, error) {
  m.rejected.inc({ reason });
  return res.status(status).json({ error });
}

// Upload: body is the raw encrypted blob (iv || ciphertext).
// Options travel in headers, all validated server-side.
app.post(
  '/api/upload',
  uploadLimiter,
  express.raw({ type: 'application/octet-stream', limit: MAX_FILE_MB * 1024 * 1024 }),
  async (req, res) => {
    try {
      const body = req.body;
      if (!Buffer.isBuffer(body) || body.length < 29) {
        return reject(res, 400, 'invalid_input', 'Empty or invalid upload');
      }

      const encryptedMeta = String(req.get('X-Encrypted-Meta') || '');
      if (!/^[A-Za-z0-9_-]{20,4096}$/.test(encryptedMeta)) {
        return reject(res, 400, 'invalid_input', 'Invalid metadata');
      }

      const expiresIn = Math.floor(Number(req.get('X-Expires-In')));
      if (!Number.isFinite(expiresIn) || expiresIn < 60 || expiresIn > MAX_EXPIRY_SECONDS) {
        return reject(res, 400, 'invalid_input', 'Invalid expiry');
      }

      const maxDownloads = Math.floor(Number(req.get('X-Max-Downloads')));
      if (!Number.isFinite(maxDownloads) || maxDownloads < 1 || maxDownloads > MAX_DOWNLOADS) {
        return reject(res, 400, 'invalid_input', 'Invalid download limit');
      }

      const salt = String(req.get('X-Password-Salt') || '');
      if (salt && !/^[A-Za-z0-9_-]{22}$/.test(salt)) {
        return reject(res, 400, 'invalid_input', 'Invalid salt');
      }

      const id = newId();
      const deleteToken = crypto.randomBytes(24).toString('base64url');

      await fsp.writeFile(filePath(id), body);
      await writeMeta(id, {
        encryptedMeta,
        salt: salt || null,
        expiresAt: Date.now() + expiresIn * 1000,
        remainingDownloads: maxDownloads,
        deleteTokenHash: sha256(deleteToken).toString('hex'),
        size: body.length,
      });

      m.uploads.inc();
      m.uploadBytes.inc(body.length);
      res.status(201).json({ id, deleteToken });
    } catch (err) {
      console.error('upload error', err);
      res.status(500).json({ error: 'Upload failed' });
    }
  }
);

// Public info needed to decrypt (does NOT consume a download).
app.get('/api/file/:id/info', async (req, res) => {
  const meta = await readMeta(req.params.id);
  if (!meta) return res.status(404).json({ error: 'File not found or expired' });
  res.set('Cache-Control', 'no-store');
  res.json({
    encryptedMeta: meta.encryptedMeta,
    salt: meta.salt,
    hasPassword: !!meta.salt,
    expiresAt: meta.expiresAt,
    remainingDownloads: meta.remainingDownloads,
    size: meta.size,
  });
});

// Download the encrypted blob. Consumes one download.
app.get('/api/file/:id', async (req, res) => {
  const id = req.params.id;
  const meta = await withLock(id, async () => {
    const rec = await readMeta(id);
    if (!rec) return null;
    rec.remainingDownloads -= 1;
    // Always save the new count, even 0: otherwise, while the last download is
    // still streaming, another request would still see "1 left" and get in.
    await writeMeta(id, rec);
    return rec;
  });
  if (!meta) return res.status(404).json({ error: 'File not found or expired' });
  m.downloads.inc();

  res.set({
    'Content-Type': 'application/octet-stream',
    'Content-Length': meta.size,
    'Cache-Control': 'no-store',
  });
  const stream = fs.createReadStream(filePath(id));
  stream.on('error', () => res.destroy());
  stream.on('close', () => {
    if (meta.remainingDownloads <= 0) {
      deleteFile(id);
      m.deletes.inc({ reason: 'download_limit' });
    }
  });
  stream.pipe(res);
});

// Delete early (sender only, needs the delete token).
app.delete('/api/file/:id', async (req, res) => {
  const meta = await readMeta(req.params.id);
  const token = String(req.get('X-Delete-Token') || '');
  if (!meta || !token) return res.status(404).json({ error: 'Not found' });
  const a = sha256(token);
  const b = Buffer.from(meta.deleteTokenHash, 'hex');
  if (!crypto.timingSafeEqual(a, b)) return reject(res, 404, 'bad_delete_token', 'Not found');
  await deleteFile(req.params.id);
  m.deletes.inc({ reason: 'sender' });
  res.json({ ok: true });
});

// ---------- Pages ----------
app.get('/d/:id', (req, res) => res.sendFile(path.join(__dirname, 'public', 'download.html')));
app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html' }));

// Errors from express.raw (e.g. too large)
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') {
    return reject(res, 413, 'too_large', `File too large (max ${MAX_FILE_MB} MB)`);
  }
  console.error(err);
  res.status(500).json({ error: 'Server error' });
});

// ---------- Cleanup of expired files ----------
async function cleanup() {
  const names = await fsp.readdir(META_DIR).catch(() => []);
  for (const n of names) {
    if (n.endsWith('.json')) await readMeta(n.slice(0, -5)); // readMeta deletes if expired
  }
}
setInterval(cleanup, 10 * 60 * 1000).unref();
cleanup();

app.listen(PORT, () => console.log(`Secure Share running on http://localhost:${PORT}`));

// ---------- Metrics server (separate, internal port) ----------
const metricsApp = express();
metricsApp.disable('x-powered-by');
metricsApp.get('/metrics', async (req, res) => {
  res.set('Content-Type', register.contentType);
  res.end(await register.metrics());
});
metricsApp.listen(METRICS_PORT, METRICS_HOST, () =>
  console.log(`Metrics on http://${METRICS_HOST}:${METRICS_PORT}/metrics (internal only)`)
);  