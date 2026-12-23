const http = require('http');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const BASE_URL = process.env.ANGEL_BASE_URL || 'https://apiconnect.angelone.in';
const API_KEY = process.env.ANGEL_API_KEY || '';
const CLIENT_ID = process.env.ANGEL_CLIENT_ID || '';
const MPIN = process.env.ANGEL_MPIN || '';
const TOTP_SECRET = process.env.ANGEL_TOTP_SECRET || '';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '*';

let cachedJwt = null;
let cachedAt = 0;

function base32ToBuffer(base32) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(base32).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const ch of clean) {
    const val = alphabet.indexOf(ch);
    if (val >= 0) bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function generateTOTP(secret) {
  const key = base32ToBuffer(secret);
  const counter = Math.floor(Date.now() / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = hmac.readUInt32BE(offset) & 0x7fffffff;
  return String(code % 1000000).padStart(6, '0');
}

function baseHeaders(jwt) {
  const h = {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
    'X-UserType': 'USER',
    'X-SourceID': 'WEB',
    'X-ClientLocalIP': '127.0.0.1',
    'X-ClientPublicIP': '127.0.0.1',
    'X-MACAddress': '00:00:00:00:00:00',
    'X-PrivateKey': API_KEY
  };
  if (jwt) h['Authorization'] = 'Bearer ' + jwt;
  return h;
}

async function parseResponse(res) {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`Angel One Blocked (${res.status}): ${text.slice(0, 120)}`);
  }
}

async function getJwt(forceRefresh = false) {
  const ageMs = Date.now() - cachedAt;
  if (!forceRefresh && cachedJwt && ageMs < 6 * 60 * 60 * 1000) {
    return cachedJwt;
  }
  if (!API_KEY || !CLIENT_ID || !MPIN || !TOTP_SECRET) {
    throw new Error('Environment variables missing');
  }
  const res = await fetch(`${BASE_URL}/rest/auth/angelbroking/user/v1/loginByPassword`, {
    method: 'POST',
    headers: baseHeaders(),
    body: JSON.stringify({
      clientcode: CLIENT_ID,
      password: MPIN,
      totp: generateTOTP(TOTP_SECRET)
    })
  });
  const data = await parseResponse(res);
  if (!data || !data.status || !data.data || !data.data.jwtToken) {
    throw new Error((data && data.message) || 'Login failed');
  }
  cachedJwt = data.data.jwtToken;
  cachedAt = Date.now();
  return cachedJwt;
}

async function fetchLtp(exchange, symboltoken, retry = true) {
  const jwt = await getJwt(false);
  const res = await fetch(`${BASE_URL}/rest/secure/angelbroking/market/v1/quote/`, {
    method: 'POST',
    headers: baseHeaders(jwt),
    body: JSON.stringify({
      mode: 'LTP',
      exchangeTokens: { [exchange]: [String(symboltoken)] }
    })
  });
  const data = await parseResponse(res);
  if (retry && (!data || !data.status)) {
    cachedJwt = null;
    return fetchLtp(exchange, symboltoken, false);
  }
  return data;
}

function sendJson(res, statusCode, obj) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(JSON.stringify(obj));
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return sendJson(res, 200, { ok: true });
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);

  if (url.pathname === '/' || url.pathname === '/health') {
    const configured = Boolean(API_KEY && CLIENT_ID && MPIN && TOTP_SECRET);
    return sendJson(res, 200, { ok: true, service: 'abhisingh-trade-bridge', configured });
  }

  if (url.pathname === '/ltp' && req.method === 'GET') {
    try {
      const exchange = (url.searchParams.get('exchange') || 'NSE').toUpperCase();
      const token = url.searchParams.get('token') || '99926000';
      const data = await fetchLtp(exchange, token);
      return sendJson(res, 200, data);
    } catch (err) {
      return sendJson(res, 500, { status: false, message: err.message });
    }
  }

  return sendJson(res, 404, { status: false, message: 'Not found' });
});

server.listen(PORT, () => console.log('Bridge running on port ' + PORT));
