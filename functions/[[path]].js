// Edge gateway: static cover site + signed-cookie gate + path-rewriting passthrough.
// Runs as a Cloudflare Pages Function (catch-all). Never logged to the browser.

const DEFAULTS = {
  target: 'remote.sid0x.me',
  cookie: '__Host-cf_edge_ctx',
  ttl: 43200,
};

const enc = new TextEncoder();

const cfg = (env) => ({
  target: env.TARGET_HOST || DEFAULTS.target,
  key: env.HMAC_SECRET || '',
  shield: env.ORIGIN_SHIELD_KEY || '',
  cookie: env.COOKIE_NAME || DEFAULTS.cookie,
  kv: env.BACKUP || null,
  gate: env.GATE_SECRET || '',
  tg: env.TG_BOT_TOKEN || '',
  chat: env.TG_CHAT_ID || '',
  funnel: env.FUNNEL_CONTROL_SECRET || '',
  opencode: env.OPENCODE_CONTROL_SECRET || '',
});

const toHex = (buf) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

async function digest(str) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(str)));
}

async function hmac(msg, key) {
  const k = await crypto.subtle.importKey(
    'raw',
    enc.encode(key),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return toHex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}

// Length-independent compare: both sides are hashed to 32 bytes first.
async function sameText(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !b) return false;
  const [x, y] = await Promise.all([digest(a), digest(b)]);
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

function sameHex(a, b) {
  if (a.length !== b.length || a.length === 0) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

function readCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}

async function tokenValid(token, key) {
  if (!token || !key) return false;
  const dot = token.indexOf('.');
  if (dot < 1) return false;
  const exp = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!/^\d{1,12}$/.test(exp)) return false;
  if (Number(exp) * 1000 < Date.now()) return false;
  return sameHex(sig, await hmac(exp, key));
}

const authed = async (request, c) => tokenValid(readCookie(request, c.cookie), c.key);

// --- TOTP (RFC 6238, SHA-1 / 6 digits / 30 s) — secret lives only in the Pages env ---
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32decode(s) {
  let bits = 0;
  let val = 0;
  const out = [];
  for (const ch of s.toUpperCase().replace(/[^A-Z2-7]/g, '')) {
    val = (val << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function totpAt(secret, step) {
  const k = await crypto.subtle.importKey(
    'raw',
    b32decode(secret),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  dv.setUint32(0, Math.floor(step / 2 ** 32));
  dv.setUint32(4, step >>> 0);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', k, buf));
  const o = mac[19] & 0xf;
  const n =
    (((mac[o] & 0x7f) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3]) % 1e6;
  return String(n).padStart(6, '0');
}

// ±1 step of drift so a slightly-off phone clock still works.
async function totpValid(input, secret) {
  if (!/^\d{6}$/.test(input) || !secret) return false;
  const step = Math.floor(Date.now() / 30000);
  let ok = false;
  for (let d = -1; d <= 1; d++) {
    if (await sameText(input, await totpAt(secret, step + d))) ok = true;
  }
  return ok;
}

// Recovery codes: 8 slots × 6 digits, so they fit the same box as the rotating code.
// A slot's nonce lives in KV, so spending a code retires it and the next reveal shows a new one.
async function backupList(secret, kv) {
  const out = [];
  for (let i = 0; i < 8; i++) {
    const nonce = (kv && (await kv.get(`slot/${i}`))) || '0';
    const h = await hmac(`backup/${i}/${nonce}`, secret);
    out.push({ i, nonce, code: String(parseInt(h.slice(0, 8), 16) % 1e6).padStart(6, '0') });
  }
  return out;
}

// {totp:true} | {slot, nonce} | null
async function codeHit(input, secret, kv) {
  if (!secret) return null;
  if (await totpValid(input, secret)) return { totp: true };
  if (!/^\d{6}$/.test(input)) return null;
  for (const s of await backupList(secret, kv)) {
    if (await sameText(s.code, input)) return { slot: s.i, nonce: s.nonce };
  }
  return null;
}

// --- password (PBKDF2-SHA256, stored only as "pbkdf2$iters$salt$hash" in KV) ---
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (ch) => ch.charCodeAt(0));

function b32encode(bytes) {
  let bits = 0;
  let val = 0;
  let out = '';
  for (const b of bytes) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits) out += B32[(val << (5 - bits)) & 31];
  return out;
}

async function pwHash(pw, salt, iters) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: unb64(salt), iterations: iters, hash: 'SHA-256' },
    k,
    256
  );
  return b64(bits);
}

async function newPw(pw) {
  const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
  return `pbkdf2$100000$${salt}$${await pwHash(pw, salt, 100000)}`;
}

async function pwOk(pw, stored) {
  if (!stored) return false;
  const [algo, iters, salt, hash] = stored.split('$');
  if (algo !== 'pbkdf2' || !salt || !hash) return false;
  return sameText(await pwHash(pw, salt, Number(iters) || 100000), hash);
}

const totpOf = async (c) => (c.kv ? (await c.kv.get('auth/totp')) || '' : '');

// Password first; the 6-digit code is required only when an authenticator is enrolled.
async function authCheck(body, c) {
  const pw = typeof body.password === 'string' ? body.password : '';
  // ponytail: one short shared key opens everything — skips password + TOTP.
  // Unset GATE_SECRET in the Pages env to fall back to password + TOTP only.
  if (c.gate && (await sameText(pw, c.gate))) return { ok: true, method: 'access key' };
  if (!(await pwOk(pw, c.kv ? await c.kv.get('auth/pw') : ''))) return { ok: false };
  const secret = await totpOf(c);
  if (!secret) return { ok: true, method: 'password' };
  const hit = await codeHit(typeof body.payload === 'string' ? body.payload.trim() : '', secret, c.kv);
  if (!hit) return { ok: false, need: true };
  return { ok: true, hit, secret, method: hit.totp ? 'password + authenticator' : 'password + recovery code' };
}


const esc = (s) =>
  String(s).replace(/[&<>]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[ch]);

const json = (o, status = 200) =>
  new Response(JSON.stringify(o), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });


function deviceOf(ua) {
  const os = /Windows/.test(ua)
    ? 'Windows'
    : /Android/.test(ua)
      ? 'Android'
      : /iPhone|iPad|iPod/.test(ua)
        ? 'iOS'
        : /Mac OS X/.test(ua)
          ? 'macOS'
          : /Linux/.test(ua)
            ? 'Linux'
            : 'unknown OS';
  const br = /Edg\//.test(ua)
    ? 'Edge'
    : /OPR\//.test(ua)
      ? 'Opera'
      : /Firefox\//.test(ua)
        ? 'Firefox'
        : /Chrome\//.test(ua)
          ? 'Chrome'
          : /Safari\//.test(ua)
            ? 'Safari'
            : 'unknown browser';
  return `${br} · ${os} · ${/Mobile|Android|iPhone/.test(ua) ? 'mobile' : 'desktop'}`;
}

// Best-effort alert to the owner. Never let a Telegram hiccup affect the login itself.
async function notify(c, ok, request, note) {
  if (!c.tg || !c.chat) return;
  const cf = request.cf || {};
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const place = [cf.city, cf.region, cf.country].filter(Boolean).join(', ') || 'unknown';
  const org = [cf.asn ? `AS${cf.asn}` : '', cf.asOrganization || ''].filter(Boolean).join(' ') || 'unknown';
  const when = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const text = [
    ok ? '🟢 <b>SIGN-IN OK</b>' : '🔴 <b>SIGN-IN REJECTED</b>',
    `🕒 <code>${when}</code>`,
    `🌐 <code>${esc(ip)}</code> — ${esc(place)}`,
    `🏢 ${esc(org)}${cf.colo ? ` · ${esc(cf.colo)}` : ''}`,
    `💻 ${esc(deviceOf(request.headers.get('user-agent') || ''))}`,
    `🔑 ${esc(note)}`,
    `🛡 ${esc(request.headers.get('cf-ipcountry') || '')} · ${esc(cf.httpProtocol || '')}${cf.tlsVersion ? ` · TLS ${esc(cf.tlsVersion)}` : ''}`,
  ].join('\n');
  try {
    const r = await fetch(`https://api.telegram.org/bot${c.tg}/sendMessage`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        chat_id: c.chat,
        text,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
      }),
    });
    console.log('tg-alert', r.status);
  } catch {
    /* ponytail: alerts are best-effort */
  }
}

async function gate(request, c) {
  let body = null;
  try {
    body = await request.json();
  } catch {
    return new Response(null, { status: 204 });
  }
  if (!body || typeof body !== 'object') return new Response(null, { status: 204 });

  // Per-IP lockout: 10 misses per 15 min, so 6-digit guessing is not free.
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const lockKey = `fail/${ip}`;
  const fails = Number((c.kv ? await c.kv.get(lockKey) : 0) || 0);
  if (fails >= 10) return new Response(null, { status: 204 });

  const res = await authCheck(body, c);
  if (!res.ok) {
    await new Promise((r) => setTimeout(r, 300)); // ponytail: speed bump, real throttling is the KV lock above
    if (c.kv) await c.kv.put(lockKey, String(fails + 1), { expirationTtl: 900 });
    // One alert per minute, so a brute-force burst is one message, not a thousand.
    const guard = c.kv ? await c.kv.get('alert') : null;
    if (!guard) {
      if (c.kv) await c.kv.put('alert', '1', { expirationTtl: 60 });
      const why = res.need ? 'password accepted, 6-digit code wrong' : 'wrong password';
      await notify(c, false, request, `${why} (${fails + 1} miss${fails ? 'es' : ''} from this IP)`);
    }
    // Tell the dialog to reveal the code field — the password itself was right.
    return new Response(null, { status: 204, headers: res.need ? { 'x-need-code': '1' } : {} });
  }

  if (c.kv) await c.kv.delete(lockKey);
  // Spend a recovery code. ponytail: no atomic compare-and-swap — two simultaneous uses of the
  // same code can both pass; add a Durable Object if that ever matters.
  if (res.hit && res.hit.slot !== undefined && c.kv) {
    await c.kv.put(`slot/${res.hit.slot}`, String(Number(res.hit.nonce) + 1));
  }
  await notify(c, true, request, res.method);

  const exp = Math.floor(Date.now() / 1000) + DEFAULTS.ttl;
  const token = `${exp}.${await hmac(String(exp), c.key)}`;
  return new Response(null, {
    status: 200,
    headers: {
      'set-cookie': `${c.cookie}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${DEFAULTS.ttl}`,
      'cache-control': 'no-store',
    },
  });
}

// Anything unauthenticated looks like the static cover site.
async function coverIndex(context) {
  try {
    const index = await context.env.ASSETS.fetch(
      new Request(new URL('/', context.request.url), context.request)
    );
    return new Response(await index.text(), {
      status: 200,
      headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
    });
  } catch {
    return new Response('', { status: 200, headers: { 'content-type': 'text/html' } });
  }
}

async function cover(context) {
  const res = await context.next();
  if (res.status !== 404) return res;
  return coverIndex(context);
}

function fixUrl(value, c, host) {
  const bare = c.target.replace(/^https?:\/\//, '').replace(/\/$/, '');
  const origin = c.target.includes('://') ? c.target.replace(/\/$/, '') : `https://${bare}`;
  return value
    .replaceAll(`${origin}/guacamole`, `https://${host}/workspace`)
    .replaceAll(`https://${bare}/guacamole`, `https://${host}/workspace`)
    .replaceAll(`http://${bare}/guacamole`, `https://${host}/workspace`)
    .replace(/^\/guacamole(\/|$)/, '/workspace$1');
}

function fixCookie(value) {
  return String(value)
    .replace(/;\s*domain=[^;]*/gi, '')
    .replace(/;\s*path=\/guacamole\/?/gi, '; Path=/workspace');
}

async function passthrough(context, c) {
  const { request } = context;
  const url = new URL(request.url);
  const origin = c.target.includes('://') ? c.target : `https://${c.target}`;
  const target = new URL(origin);
  target.pathname = url.pathname.replace(/^\/workspace/, '/guacamole') || '/guacamole';
  target.search = url.search;

  // Clone the incoming request so Cloudflare's Fetch runtime preserves WebSocket upgrades.
  const upstreamRequest = new Request(target.toString(), request);
  const headers = upstreamRequest.headers;
  const rest = (request.headers.get('cookie') || '')
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith(`${c.cookie}=`))
    .join('; ');
  if (rest) headers.set('cookie', rest);
  else headers.delete('cookie');

  headers.set('x-edge-shield', c.shield);
  headers.set('x-forwarded-host', url.host);
  headers.set('x-forwarded-proto', 'https');
  const ip = request.headers.get('cf-connecting-ip');
  if (ip) headers.set('x-forwarded-for', ip);

  const upstream = await fetch(upstreamRequest, { redirect: 'manual' });

  if (upstream.webSocket) {
    return new Response(null, { status: 101, webSocket: upstream.webSocket });
  }

  const out = new Headers(upstream.headers);
  const loc = out.get('location');
  if (loc) out.set('location', fixUrl(loc, c, url.host));

  const cookies = out.getSetCookie ? out.getSetCookie() : [];
  if (cookies.length) {
    out.delete('set-cookie');
    for (const v of cookies) out.append('set-cookie', fixCookie(v));
  }

  const type = out.get('content-type') || '';
  // ponytail: skip buffering for /tunnel — Guacamole streams real-time data there
  if ((type.includes('text/html') || type.includes('javascript')) && !target.pathname.includes('/tunnel')) {
    out.delete('content-encoding');
    out.delete('content-length');
    const text = (await upstream.text()).replaceAll('/guacamole', '/workspace');
    return new Response(text, { status: upstream.status, headers: out });
  }

  if ([101, 204, 205, 304].includes(upstream.status)) {
    return new Response(null, { status: upstream.status, headers: out });
  }
  return new Response(upstream.body, { status: upstream.status, headers: out });
}

export async function onRequest(context) {
  const { request } = context;
  const c = cfg(context.env);
  const url = new URL(request.url);
  const path = url.pathname;

  // OpenCode needs its own origin: its SPA and API use root-relative paths.
  if (url.hostname === 'code.sid0x.me') {
    if (path === '/_entry') {
      const token = url.searchParams.get('token') || '';
      const expiry = Number(token.split('.')[0]);
      if (expiry > Date.now() / 1000 + 65 || !(await tokenValid(token, c.key))) return coverIndex(context);
      const exp = String(Math.floor(Date.now() / 1000) + DEFAULTS.ttl);
      return new Response(null, { status: 303, headers: {
        location: '/', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store',
        'set-cookie': `${c.cookie}=${exp}.${await hmac(exp, c.key)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${DEFAULTS.ttl}`,
      }});
    }
    if (!(await authed(request, c))) return coverIndex(context);
    const target = new URL(request.url);
    target.hostname = 'code-origin.sid0x.me';
    const upstream = new Request(target, request);
    upstream.headers.delete('cookie');
    upstream.headers.set('x-edge-shield', c.shield);
    const response = await fetch(upstream, { redirect: 'manual' });
    if (response.webSocket) return new Response(null, { status: 101, webSocket: response.webSocket });
    const headers = new Headers(response.headers);
    headers.set('cache-control', 'no-store');
    return new Response(response.body, { status: response.status, headers });
  }

  if (path === '/opencode/' || path === '/opencode') {
    if (!(await authed(request, c))) return coverIndex(context);
    const ready = await fetch('https://code-origin.sid0x.me/_opencode-control/status', {
      method: 'POST', headers: { authorization: `Bearer ${c.opencode}`, 'x-edge-shield': c.shield,
        'x-opencode-action': 'launch', 'user-agent': request.headers.get('user-agent') || 'Mozilla/5.0' },
      redirect: 'manual', signal: AbortSignal.timeout(25000),
    });
    if (!ready.ok) return json({ error: 'OpenCode could not start. Retry from the console.' }, 503);
    const exp = String(Math.floor(Date.now() / 1000) + 60);
    return new Response(null, { status: 302, headers: {
      location: `https://code.sid0x.me/_entry?token=${exp}.${await hmac(exp, c.key)}`,
      'cache-control': 'no-store', 'referrer-policy': 'no-referrer',
    }});
  }

  if (path.startsWith('/api/v1/opencode/')) {
    if (!(await authed(request, c))) return coverIndex(context);
    const action = path.slice('/api/v1/opencode/'.length);
    if (request.method !== 'POST' || !['start', 'stop', 'status', 'launch'].includes(action)) return json({ error: 'Unsupported action' }, 405);
    if (request.headers.get('origin') !== url.origin || !request.headers.get('content-type')?.startsWith('application/json')) return json({ error: 'Same-origin JSON request required' }, 403);
    if (!c.opencode) return json({ error: 'OpenCode controller not configured' }, 503);
    try {
      const response = await fetch(`https://code-origin.sid0x.me/_opencode-control/${action === 'launch' ? 'status' : action}`, {
        method: 'POST', headers: { authorization: `Bearer ${c.opencode}`, 'x-edge-shield': c.shield,
          'x-opencode-action': action, 'user-agent': request.headers.get('user-agent') || 'Mozilla/5.0' },
        redirect: 'manual', signal: AbortSignal.timeout(25000),
      });
      if (!response.ok) return json(await response.json(), 503);
      return json(await response.json());
    } catch {
      return json({ error: 'OpenCode controller unreachable' }, 503);
    }
  }

  if (path === '/api/v1/metrics' && request.method === 'POST') return gate(request, c);

  if (path === '/console' && (await authed(request, c))) {
    return Response.redirect(`${url.origin}/console/`, 302);
  }
  if (path === '/console/' || path.startsWith('/console/')) {
    return (await authed(request, c)) ? context.next() : coverIndex(context);
  }

  if (path.startsWith('/api/v1/funnel/')) {
    if (!(await authed(request, c))) return coverIndex(context);
    const action = path.slice('/api/v1/funnel/'.length);
    if (request.method !== 'POST' || !['start', 'stop', 'status'].includes(action)) {
      return json({ error: 'Unsupported action' }, 405);
    }
    if (request.headers.get('origin') !== url.origin ||
        !request.headers.get('content-type')?.startsWith('application/json')) {
      return json({ error: 'Same-origin JSON request required' }, 403);
    }
    if (!c.funnel) return json({ error: 'Funnel controller is not configured' }, 503);
    // The Funnel toggle uses the existing login; account-security actions still reauthenticate.
    try {
      const control = new URL(`/_funnel-control/${action}`, `https://${DEFAULTS.target}`);
      const upstream = await fetch(control, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${c.funnel}`, 'x-edge-shield': c.shield,
          'user-agent': request.headers.get('user-agent') || 'Mozilla/5.0',
        },
        redirect: 'manual',
        signal: AbortSignal.timeout(25000),
      });
      console.log('funnel-control upstream', upstream.status, upstream.headers.get('content-type'));
      const data = await upstream.json();
      if (!upstream.ok) return json({ error: 'VM controller unavailable; try Status before retrying' }, 503);
      return json(data);
    } catch (error) {
      console.log('funnel-control failure', error.name, error.message);
      return json({ error: 'VM controller unreachable; try Status before retrying' }, 503);
    }
  }

  // Who am I: tells the console which fields a step-up dialog must show.
  if (path === '/api/v1/session/state' && request.method === 'GET') {
    if (!(await authed(request, c))) return new Response(null, { status: 204 });
    return json({ totp: !!(await totpOf(c)) });
  }

  // Every mutation below needs the live cookie *and* the credentials re-entered.
  if (path.startsWith('/api/v1/session/') && request.method === 'POST') {
    if (!(await authed(request, c))) return new Response(null, { status: 204 });
    const action = path.slice('/api/v1/session/'.length);
    if (action === 'logout') {
      return new Response(null, {
        status: 200,
        headers: {
          'set-cookie': `${c.cookie}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`,
          'cache-control': 'no-store',
        },
      });
    }

    const body = await request.json().catch(() => null);
    const res = body ? await authCheck(body, c) : { ok: false };
    if (!res.ok) {
      await new Promise((r) => setTimeout(r, 300));
      return new Response(null, { status: 204, headers: res.need ? { 'x-need-code': '1' } : {} });
    }
    if (res.hit && res.hit.slot !== undefined && c.kv) {
      await c.kv.put(`slot/${res.hit.slot}`, String(Number(res.hit.nonce) + 1));
    }

    if (action === 'codes') {
      const backup = res.secret ? (await backupList(res.secret, c.kv)).map((s) => s.code) : [];
      return json({ backup });
    }

    if (action === 'password') {
      const next = typeof body.next === 'string' ? body.next : '';
      if (next.length < 10) return new Response(null, { status: 204 });
      await c.kv.put('auth/pw', await newPw(next));
      return json({ ok: true });
    }

    if (action === 'totp') {
      const step = body.next;
      if (step === 'setup') {
        const secret = b32encode(crypto.getRandomValues(new Uint8Array(20)));
        await c.kv.put('auth/totp_pending', secret, { expirationTtl: 600 });
        return json({
          secret,
          uri: `otpauth://totp/sidinsearch:ops?secret=${secret}&issuer=sidinsearch&algorithm=SHA1&digits=6&period=30`,
        });
      }
      if (step === 'enable') {
        const pending = await c.kv.get('auth/totp_pending');
        if (!pending || !(await totpValid(String(body.payload || '').trim(), pending))) {
          return new Response(null, { status: 204 });
        }
        await c.kv.put('auth/totp', pending);
        await c.kv.delete('auth/totp_pending');
        return json({ backup: (await backupList(pending, c.kv)).map((s) => s.code) });
      }
      if (step === 'disable') {
        await c.kv.delete('auth/totp');
        await c.kv.delete('auth/totp_pending');
        return json({ ok: true });
      }
    }
    return new Response(null, { status: 204 });
  }

  if (path === '/workspace' || path.startsWith('/workspace/')) {
    if (await authed(request, c)) {
      if (path === '/workspace') {
        return Response.redirect(`${url.origin}/workspace/${url.search}`, 302);
      }
      return passthrough(context, c);
    }
    return cover(context);
  }

  return cover(context);
}
