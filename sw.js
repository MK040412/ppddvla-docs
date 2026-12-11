// Service worker of the encrypted wiki site (scripts/build_wiki_encrypted.sh builds it, scripts/wiki/seal.mjs seals it).
//
// Every file of the Docusaurus build is published only as _enc/<id>.bin = 12-byte IV + AES-256-GCM ciphertext and tag
// (additional data = id), gzip-compressed first where that helps. _enc/m.bin is the manifest
// { files: { "<path>": [id, content type, gzip 0|1] } }, always gzip-compressed, sealed the same way with additional
// data "m". The key is in the password page (index.html and 404.html, StatiCrypt): once the password opens it, it
// registers this worker and posts the key, which stays in IndexedDB until it expires or the reader logs out.
// Without a key, or with the key of an older deploy, every navigation gets the password page from the network.
'use strict';

const SCOPE = new URL(self.registration.scope).pathname; // "/ppddvla-docs/"
const MANIFEST = SCOPE + '_enc/m.bin';
const utf8 = new TextEncoder();

// ── key store: the browser stops an idle worker, so the key lives in IndexedDB, not in memory ──
function openDb() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open('ppddvla-docs-sw', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function kv(mode, op) {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction('kv', mode);
      const r = op(tx.objectStore('kv'));
      tx.oncomplete = () => resolve(r.result);
      tx.onerror = tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}
const readKey = () => kv('readonly', (s) => s.get('key'));
const writeKey = (v) => kv('readwrite', (s) => s.put(v, 'key'));
const dropKey = () => kv('readwrite', (s) => s.delete('key'));

// ── decryption ──
function open(key, buf, aad) {
  return crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: buf.slice(0, 12), additionalData: utf8.encode(aad) },
    key,
    buf.slice(12),
  );
}
function gunzip(buf) {
  return new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
}

/** the key and the manifest, or null (no key, an expired one, or one of an older deploy) */
async function load(navigation) {
  const rec = await readKey();
  if (!rec) return null;
  // expiry is checked on navigations only, so that an open page does not lose its next chunk half way
  if (navigation && !(rec.exp > Date.now())) {
    await dropKey();
    return null;
  }
  const raw = Uint8Array.from(atob(rec.k), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
  // a navigation revalidates the manifest, so a new deploy is seen at once
  const r = await fetch(MANIFEST, { cache: navigation ? 'no-cache' : 'default' });
  if (!r.ok) return null;
  let files;
  try {
    files = JSON.parse(new TextDecoder().decode(await gunzip(await open(key, await r.arrayBuffer(), 'm')))).files;
  } catch {
    await dropKey(); // sealed with another key: a newer deploy, whose password page hands over the new key
    return null;
  }
  return { key, files };
}

let state = null; // Promise of load(): shared by the requests of one page
function current(navigation) {
  if (navigation || !state) {
    const p = load(navigation).catch(() => null);
    state = p;
    p.then((s) => {
      if (!s && state === p) state = null; // try again on the next request
    });
  }
  return state;
}

// a video asks for many byte ranges: keep the last few decrypted ones (by id, which is new on every deploy)
const media = new Map();
async function plain(s, path) {
  const [id, type, gz] = s.files[path];
  const get = async () => {
    const r = await fetch(SCOPE + '_enc/' + id + '.bin');
    if (!r.ok) throw new Error(path + ': ' + r.status);
    const body = await open(s.key, await r.arrayBuffer(), id);
    return gz ? gunzip(body) : body;
  };
  if (!/^(video|audio)\//.test(type)) return get();
  let p = media.get(id);
  if (!p) {
    p = get();
    media.set(id, p);
    p.catch(() => media.delete(id));
    while (media.size > 3) media.delete(media.keys().next().value);
  }
  return p;
}

async function reply(s, path, req, status) {
  const buf = await plain(s, path);
  const size = buf.byteLength;
  const head = { 'Content-Type': s.files[path][1], 'Accept-Ranges': 'bytes', 'Cache-Control': 'no-store' };
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.get('range') || '');
  if (status === 200 && m && (m[1] || m[2])) {
    let a, b;
    if (m[1] === '') {
      a = Math.max(0, size - Number(m[2]));
      b = size - 1;
    } else {
      a = Number(m[1]);
      b = m[2] ? Math.min(Number(m[2]), size - 1) : size - 1;
    }
    if (a >= size || a > b) {
      return new Response(null, { status: 416, headers: { ...head, 'Content-Range': `bytes */${size}` } });
    }
    return new Response(buf.slice(a, b + 1), {
      status: 206,
      headers: { ...head, 'Content-Range': `bytes ${a}-${b}/${size}`, 'Content-Length': String(b - a + 1) },
    });
  }
  return new Response(buf, { status, headers: { ...head, 'Content-Length': String(size) } });
}

/** the file of a path: "a/b" is "a/b.html" or "a/b/index.html", as on GitHub Pages */
function find(files, p) {
  const has = (k) => Object.prototype.hasOwnProperty.call(files, k);
  const tries = p === '' || p.endsWith('/') ? [p + 'index.html', p.slice(0, -1) + '.html'] : [p, p + '.html', p + '/index.html'];
  return tries.find((k) => k !== '.html' && has(k)) ?? null;
}

/** the password page, fresh from the network (a navigation may not take a followed redirect: copy the body) */
async function passwordPage(url) {
  const r = await fetch(url.href, { cache: 'no-cache', credentials: 'same-origin' });
  return new Response(r.body, { status: r.status, statusText: r.statusText, headers: r.headers });
}

async function serve(req, url, rel) {
  const navigation = req.mode === 'navigate';
  if (navigation && url.searchParams.has('staticrypt_logout')) {
    // log out: forget the key here; the password page forgets the remembered password (StatiCrypt)
    await dropKey().catch(() => {});
    state = null;
    media.clear();
    return passwordPage(url);
  }
  if (navigation) {
    // the router knows "/a/b", not "/a/b.html" or "/a/b/index.html" (old Sphinx addresses): send the reader there
    const route =
      rel === 'index.html'
        ? ''
        : rel.endsWith('/index.html')
          ? rel.slice(0, -'index.html'.length)
          : rel.endsWith('.html')
            ? rel.slice(0, -'.html'.length)
            : null;
    if (route !== null) return Response.redirect(new URL(SCOPE + route + url.search, url).href, 302);
  }
  const s = await current(navigation);
  if (!s) return navigation ? passwordPage(url) : fetch(req);
  let p = rel;
  try {
    p = decodeURIComponent(rel);
  } catch {
    // keep the raw path
  }
  const file = find(s.files, p);
  try {
    if (file) return await reply(s, file, req, 200);
    if (navigation) return await reply(s, p.startsWith('en/') && s.files['en/404.html'] ? 'en/404.html' : '404.html', req, 404);
    return new Response('Not found', { status: 404, headers: { 'Content-Type': 'text/plain' } });
  } catch {
    state = null; // a file of an older deploy is gone: start again from the password page
    return navigation ? passwordPage(url) : new Response('', { status: 503 });
  }
}

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('message', (e) => {
  const d = e.data || {};
  if (d.type !== 'unlock' || typeof d.key !== 'string') return;
  const port = e.ports && e.ports[0];
  e.waitUntil(
    writeKey({ k: d.key, exp: Number(d.exp) || 0 })
      .then(() => {
        state = null;
        media.clear();
        if (port) port.postMessage('ok');
      })
      .catch((err) => port && port.postMessage('error: ' + err)),
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(SCOPE)) return;
  const rel = url.pathname.slice(SCOPE.length);
  if (rel === 'sw.js' || rel.startsWith('_enc/')) return;
  e.respondWith(serve(req, url, rel));
});
