// Client-side crypto. Everything here runs in the browser.
// File key: random 256-bit AES-GCM key, carried in the URL fragment.
// Optional password: PBKDF2-SHA256 (600k iterations) -> 256 bits, XORed with the
// link key. The final key needs BOTH the link AND the password.

const PBKDF2_ITERATIONS = 600000;

function b64urlEncode(bytes) {
  let s = '';
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, arr.subarray(i, i + 0x8000));
  }
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlDecode(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '==='.slice((s.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

async function passwordBytes(password, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    base,
    256
  );
  return new Uint8Array(bits);
}

// Build the AES key from the link secret (+ password if any).
async function buildKey(linkSecret, password, salt) {
  let keyBytes = linkSecret;
  if (password) {
    const pw = await passwordBytes(password, salt);
    keyBytes = linkSecret.map((b, i) => b ^ pw[i]);
  }
  return crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

// Output format: iv (12 bytes) || ciphertext+tag
async function encryptBytes(key, data) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
  const out = new Uint8Array(12 + ct.byteLength);
  out.set(iv, 0);
  out.set(new Uint8Array(ct), 12);
  return out;
}

async function decryptBytes(key, blob) {
  const bytes = new Uint8Array(blob);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12) }, key, bytes.subarray(12));
}

window.SecureCrypto = { b64urlEncode, b64urlDecode, randomBytes, buildKey, encryptBytes, decryptBytes };
