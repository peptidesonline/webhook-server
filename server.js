/**
 * Minimal, production-minded webhook system in a single file.
 *
 * Features
 * - Create/list/delete subscriptions with per-subscriber secret
 * - Publish events to all matching subscribers (by event type)
 * - HMAC-SHA256 signatures (header: `Webhook-Signature: t=...,v1=...`)
 * - Retries with exponential backoff and jitter
 * - Idempotent event IDs; delivery attempts included for receiver dedupe
 * - Secret rotation
 * - In-memory stores (swap with DB/queue in prod)
 *
 * Requires: Node 18+ (for global fetch and crypto.randomUUID)
 * Install deps: npm i express
 * Run: node server.js
 */

const express = require('express');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// --- Middleware to preserve the raw body for signature examples if needed ---
app.use((req, res, next) => {
  let data = [];
  req.on('data', (chunk) => data.push(chunk));
  req.on('end', () => {
    req.rawBody = Buffer.concat(data);
    try {
      // Only parse JSON if content-type is JSON and body exists
      if (req.headers['content-type'] && req.headers['content-type'].includes('application/json') && req.rawBody.length) {
        req.body = JSON.parse(req.rawBody.toString('utf8'));
      }
    } catch (_) {
      // If JSON parse fails, leave req.body undefined; handlers can deal with it
    }
    next();
  });
});

// ---- In-memory stores ----
/** @type {Map<string, {id: string, url: string, events: Set<string>, secret: string, createdAt: string}>} */
const subscriptions = new Map();

/** @type {Map<string, {id: string, type: string, data: any, createdAt: string}>} */
const events = new Map();

/** @type {Map<string, {attempts: number, nextAttemptAt: number}>} */
const deliveryState = new Map(); // key = `${eventId}:${subId}`

// Backoff schedule in seconds (approx). Adjust as needed.
const BACKOFF_SECONDS = [0, 5, 30, 300, 1800]; // immediate, 5s, 30s, 5m, 30m

// ---- Helpers ----
function nowIso() {
  return new Date().toISOString();
}

function json(res, code, payload) {
  res.status(code).json(payload);
}

function validateUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch (_) {
    return false;
  }
}

function newSecret() {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Create a signature header for a given JSON string payload.
 * @param {string} secret
 * @param {string} payloadString
 * @returns {{header: string, ts: number}}
 */
function signPayload(secret, payloadString) {
  const ts = Math.floor(Date.now() / 1000);
  const toSign = `${ts}.${payloadString}`;
  const hmac = crypto.createHmac('sha256', secret).update(toSign).digest('hex');
  return { header: `t=${ts},v1=${hmac}`, ts };
}

/**
 * Parse and verify a signature (for receiver reference; not required here).
 * @param {string} header
 * @param {Buffer} rawBody
 * @param {string} secret
 */
function verifySignature(header, rawBody, secret) {
  const parts = Object.fromEntries(
    header.split(',').map((kv) => kv.trim().split('='))
  );
  const ts = Number(parts.t);
  const sig = parts.v1;
  if (!ts || !sig) return false;
  const toSign = `${ts}.${rawBody.toString('utf8')}`;
  const expected = crypto.createHmac('sha256', secret).update(toSign).digest('hex');
  const a = Buffer.from(expected, 'hex');
  const b = Buffer.from(sig, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function keyFor(eventId, subId) {
  return `${eventId}:${subId}`;
}

function jitter(ms) {
  // +/- up to 20% jitter
  const delta = ms * 0.2 * (Math.random() - 0.5) * 2;
  return Math.max(0, Math.floor(ms + delta));
}

// ---- Delivery Engine ----
const deliveryQueue = []; // items: { event, sub }
let delivering = false;

async function processQueue() {
  if (delivering) return;
  delivering = true;
  try {
    while (deliveryQueue.length > 0) {
      const item = deliveryQueue.shift();
      await deliverOne(item.event, item.sub);
    }
  } finally {
    delivering = false;
  }
}

async function deliverOne(event, sub) {
  const key = keyFor(event.id, sub.id);
  const state = deliveryState.get(key) || { attempts: 0, nextAttemptAt: 0 };
  const now = Date.now();
  if (state.nextAttemptAt > now) {
    // Not yet time; re-enqueue at end to check later
    setTimeout(() => {
      deliveryQueue.push({ event, sub });
      processQueue();
    }, state.nextAttemptAt - now);
    return;
  }

  const attempts = state.attempts + 1;
  const payload = {
    id: event.id,
    type: event.type,
    data: event.data,
    created_at: event.createdAt,
    attempt: attempts,
  };
  const body = JSON.stringify(payload);
  const { header } = signPayload(sub.secret, body);

  let ok = false;
  let status = 0;
  let text = '';
  try {
    const resp = await fetch(sub.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'MiniWebhook/1.0 (+https://example.local) ',
        'Webhook-Signature': header,
      },
      body,
    });
    status = resp.status;
    text = await resp.text();
    ok = resp.ok;
  } catch (err) {
    text = String(err && err.message ? err.message : err);
  }

  if (ok) {
    deliveryState.set(key, { attempts, nextAttemptAt: 0 });
    return; // success
  }

  // schedule retry if we have more backoff slots
  if (attempts < BACKOFF_SECONDS.length) {
    const delayMs = jitter(BACKOFF_SECONDS[attempts] * 1000);
    const next = Date.now() + delayMs;
    deliveryState.set(key, { attempts, nextAttemptAt: next });
    setTimeout(() => {
      deliveryQueue.push({ event, sub });
      processQueue();
    }, delayMs);
  } else {
    // Give up; in prod, alert or DLQ
    deliveryState.set(key, { attempts, nextAttemptAt: 0 });
    console.error(`[DLQ] Gave up delivering event ${event.id} to ${sub.id} (${sub.url}). Last status=${status} body=${text}`);
  }
}

function enqueueDeliveries(event) {
  for (const sub of subscriptions.values()) {
    if (sub.events.has('*') || sub.events.has(event.type)) {
      deliveryQueue.push({ event, sub });
    }
  }
  processQueue();
}

// ---- Routes ----
app.get('/', (req, res) => {
  json(res, 200, {
    name: 'Minimal Webhook System',
    version: '1.0.0',
    time: nowIso(),
    endpoints: {
      create_subscription: { method: 'POST', path: '/subscriptions', body: '{"url":"https://...","events":["order.created"],"secret?":"optional"}' },
      list_subscriptions: { method: 'GET', path: '/subscriptions' },
      delete_subscription: { method: 'DELETE', path: '/subscriptions/:id' },
      rotate_secret: { method: 'POST', path: '/subscriptions/:id/secret/rotate' },
      publish_event: { method: 'POST', path: '/events', body: '{"type":"order.created","data":{...}}' },
      list_events: { method: 'GET', path: '/events' },
      health: { method: 'GET', path: '/health' },
    },
  });
});

app.get('/health', (req, res) => json(res, 200, { ok: true, time: nowIso() }));

// Create subscription
app.post('/subscriptions', (req, res) => {
  const { url, events: evts, secret } = req.body || {};
  if (!url || !validateUrl(url)) return json(res, 400, { error: 'Invalid or missing url' });
  const set = new Set(Array.isArray(evts) && evts.length ? evts.map(String) : ['*']);
  const id = crypto.randomUUID();
  const sub = { id, url, events: set, secret: secret || newSecret(), createdAt: nowIso() };
  subscriptions.set(id, sub);
  json(res, 201, {
    id,
    url,
    events: [...set],
    secret: sub.secret, // show once; in prod, treat carefully
    created_at: sub.createdAt,
  });
});

// List subscriptions
app.get('/subscriptions', (req, res) => {
  const list = [...subscriptions.values()].map((s) => ({
    id: s.id,
    url: s.url,
    events: [...s.events],
    created_at: s.createdAt,
  }));
  json(res, 200, { subscriptions: list });
});

// Delete subscription
app.delete('/subscriptions/:id', (req, res) => {
  const { id } = req.params;
  if (!subscriptions.has(id)) return json(res, 404, { error: 'Not found' });
  subscriptions.delete(id);
  json(res, 200, { ok: true });
});

// Rotate secret
app.post('/subscriptions/:id/secret/rotate', (req, res) => {
  const { id } = req.params;
  const sub = subscriptions.get(id);
  if (!sub) return json(res, 404, { error: 'Not found' });
  sub.secret = newSecret();
  json(res, 200, { id: sub.id, new_secret: sub.secret }); // show once
});

// Publish event
app.post('/events', (req, res) => {
  const { type, data } = req.body || {};
  if (!type || typeof type !== 'string') return json(res, 400, { error: 'Missing type' });
  const id = crypto.randomUUID();
  const evt = { id, type, data: data ?? {}, createdAt: nowIso() };
  events.set(id, evt);
  enqueueDeliveries(evt);
  json(res, 202, { id, type, created_at: evt.createdAt });
});

// List recent events (debug)
app.get('/events', (req, res) => {
  const list = [...events.values()].slice(-100).reverse();
  json(res, 200, { events: list });
});

// --- Example receiver (for local testing) ---
// Start a second process or use the same app with a different endpoint.
app.post('/_test_receiver', (req, res) => {
  const sig = req.headers['webhook-signature'];
  // In real code, lookup the expected secret for this sender
  const expectedSecret = process.env.TEST_RECEIVER_SECRET || 'dev-secret';
  const ok = sig ? verifySignature(String(sig), req.rawBody || Buffer.from(''), expectedSecret) : false;
  console.log('Received webhook:', {
    body: req.body,
    signatureValid: ok,
  });
  res.status(200).send('ok');
});

app.listen(PORT, () => {
  console.log(`Webhook server listening on http://localhost:${PORT}`);
});

/**
 * --- Client notes ---
 *
 * 1) Subscribing
 *    curl -sX POST localhost:3000/subscriptions \
 *      -H 'content-type: application/json' \
 *      -d '{"url":"http://localhost:3000/_test_receiver","events":["order.created"],"secret":"dev-secret"}'
 *
 * 2) Publishing
 *    curl -sX POST localhost:3000/events \
 *      -H 'content-type: application/json' \
 *      -d '{"type":"order.created","data":{"order_id":"123","amount":42}}'
 *
 * 3) Verify on receiver side
 *    Use the verifySignature() helper as a reference. Receivers must keep the RAW request body.
 *
 * 4) Production hardening checklist
 *    - Replace in-memory maps with a database (Postgres) and a durable queue (e.g., Redis + worker)
 *    - Add per-subscriber timeouts, max payload size, and circuit breaker
 *    - Dead-letter queue & alerting after final retry
 *    - Per-event-type schemas and validation (e.g., using Zod/JSON Schema)
 *    - Per-tenant rate limiting and auth on admin endpoints
 *    - Observability: structured logs, metrics for success/failure/latency
 *    - Multi-secret support during rotation windows
 *    - At-least-once vs exactly-once semantics: receivers should be idempotent
 */
