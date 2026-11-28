// Nector core: variation selector stego, layers, AES. No DOM access in this file.
// ══════════════════════════════════════════════════════════════
//  VARIATION SELECTOR CORE
// ══════════════════════════════════════════════════════════════
const VS_START      = 0xFE00;
const VS_END        = 0xFE0F;
const VS_SUPP_START = 0xE0100;
const VS_SUPP_END   = 0xE01EF;

function toVariationSelector(byte) {
  if (byte >= 0 && byte <= 15)   return String.fromCodePoint(VS_START + byte);
  if (byte >= 16 && byte <= 255) return String.fromCodePoint(VS_SUPP_START + byte - 16);
  throw new Error(`Byte value must be 0–255, got ${byte}`);
}
function fromVariationSelector(cp) {
  if (cp >= VS_START      && cp <= VS_END)      return cp - VS_START;
  if (cp >= VS_SUPP_START && cp <= VS_SUPP_END) return cp - VS_SUPP_START + 16;
  return null;
}
function stripVS(text) {
  return [...text].filter(c => fromVariationSelector(c.codePointAt(0)) === null).join('');
}
function countHiddenBytes(text) {
  return [...text].filter(c => fromVariationSelector(c.codePointAt(0)) !== null).length;
}
function visibleLength(text) {
  return [...text].filter(c => fromVariationSelector(c.codePointAt(0)) === null).length;
}
function hasHiddenData(text) {
  return [...text].some(c => fromVariationSelector(c.codePointAt(0)) !== null);
}
function extractBytes(text) {
  const out = [];
  for (const ch of text) {
    const b = fromVariationSelector(ch.codePointAt(0));
    if (b !== null) out.push(b);
  }
  return new Uint8Array(out);
}

// ══════════════════════════════════════════════════════════════
//  HEADER BYTE: high nibble = encoding layer, low nibble = cipher
// ══════════════════════════════════════════════════════════════
const CIPHER = { PLAIN: 0, GCM: 1, GCM_SIV: 5 };
const CIPHER_INV = Object.fromEntries(Object.entries(CIPHER).map(([k,v]) => [v,k]));
const XFORM = { text: 0, base64: 1, base32: 2, hex: 3, binary: 4, rot13: 5, reverse: 6, deflate: 7 };
const XFORM_INV = Object.fromEntries(Object.entries(XFORM).map(([k,v]) => [v,k]));
// Old messages: 0x04 was "Base64 + AES-GCM". 0x02 / 0x03 (CBC, CTR) are retired.
function splitHeader(b) {
  if (b === 0x04) return { x: 1, c: 1 };
  return { x: b >> 4, c: b & 15 };
}

const te = s => new TextEncoder().encode(s);
const td = b => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);  // ignoreBOM keeps a leading U+FEFF
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
async function pipe(b, Stream) {
  const s = new Blob([b]).stream().pipeThrough(new Stream('deflate-raw'));
  return new Uint8Array(await new Response(s).arrayBuffer());
}
const rot13 = b => b.map(c => (c >= 65 && c <= 90) ? (c - 65 + 13) % 26 + 65 : (c >= 97 && c <= 122) ? (c - 97 + 13) % 26 + 97 : c);
const XFORMS = {
  text:    { fwd: b => b, inv: b => b },
  base64:  { fwd: b => { let s = ''; for (const c of b) s += String.fromCharCode(c); return te(btoa(s)); },
             inv: b => Uint8Array.from(atob(td(b)), c => c.charCodeAt(0)) },
  base32:  { fwd: b => { let bits = '', out = ''; for (const c of b) bits += c.toString(2).padStart(8, '0');
               for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
               return te(out); },
             inv: b => { let bits = ''; for (const ch of td(b)) bits += B32.indexOf(ch).toString(2).padStart(5, '0');
               const out = []; for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
               return Uint8Array.from(out); } },
  hex:     { fwd: b => te([...b].map(c => c.toString(16).padStart(2, '0')).join('')),
             inv: b => Uint8Array.from(td(b).match(/../g) || [], h => parseInt(h, 16)) },
  binary:  { fwd: b => te([...b].map(c => c.toString(2).padStart(8, '0')).join('')),
             inv: b => Uint8Array.from(td(b).match(/.{8}/g) || [], x => parseInt(x, 2)) },
  rot13:   { fwd: rot13, inv: rot13 },
  reverse: { fwd: b => Uint8Array.from(b).reverse(), inv: b => Uint8Array.from(b).reverse() },
  deflate: { fwd: b => pipe(b, CompressionStream), inv: b => pipe(b, DecompressionStream) },
};

// ══════════════════════════════════════════════════════════════
//  AES-GCM and AES-GCM-SIV  (iv/nonce + ciphertext + tag)
// ══════════════════════════════════════════════════════════════
async function keyBytes(keyStr) { return new Uint8Array(await crypto.subtle.digest('SHA-256', te(keyStr))); }
async function gcmKey(keyStr) { return crypto.subtle.importKey('raw', await keyBytes(keyStr), { name: 'AES-GCM' }, false, ['encrypt','decrypt']); }
let sivLib = null;
async function loadSiv() {
  if (!sivLib) {
    try { sivLib = await import('https://esm.sh/@noble/ciphers@1.3.0/aes'); }
    catch { throw new Error('Could not load the AES-GCM-SIV library. Check your connection or use AES-GCM.'); }
  }
  return sivLib.gcmsiv;
}

async function cipherEncrypt(body, keyStr, cipher) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  let ct;
  if (cipher === 'GCM_SIV') ct = (await loadSiv())(await keyBytes(keyStr), iv).encrypt(body);
  else ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await gcmKey(keyStr), body));
  const out = new Uint8Array(12 + ct.length);
  out.set(iv); out.set(ct, 12);
  return out;
}
async function cipherDecrypt(payload, keyStr, cipher) {
  if (payload.length < 12 + 16) throw new Error('Data too short to decrypt.');
  const iv = payload.slice(0, 12), ct = payload.slice(12);
  if (cipher === 'GCM_SIV') return new Uint8Array((await loadSiv())(await keyBytes(keyStr), iv).decrypt(ct));
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, await gcmKey(keyStr), ct));
}

// ══════════════════════════════════════════════════════════════
//  HIDING (spread keeps byte order: one consecutive chunk per carrier char)
// ══════════════════════════════════════════════════════════════
function clusters(s) {
  if (typeof Intl !== 'undefined' && Intl.Segmenter) return [...new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(s)].map(x => x.segment);
  return [...s];
}
function hide(clean, bytes, spread) {
  const hidden = [...bytes].map(toVariationSelector);
  const chars = clusters(clean);
  if (!spread || chars.length < 2) return clean + hidden.join('');
  const n = chars.length, base = Math.floor(hidden.length / n), extra = hidden.length % n;
  let pos = 0, out = '';
  chars.forEach((ch, i) => {
    const take = base + (i < extra ? 1 : 0);
    out += ch + hidden.slice(pos, pos + take).join('');
    pos += take;
  });
  return out;
}

async function encode(carrier, text, keyStr, cipher, xform, spread) {
  const clean = stripVS(carrier);
  if (!clean) throw new Error('Carrier has no visible characters.');
  const raw = te(text);
  let used = xform, body = await XFORMS[xform].fwd(raw);
  if (xform === 'deflate' && body.length >= raw.length) { used = 'text'; body = raw; }  // only keep it if shorter
  encode.lastLayer = used;
  const hdr = (XFORM[used] << 4) | (keyStr ? CIPHER[cipher] : 0);
  const rest = keyStr ? await cipherEncrypt(body, keyStr, cipher) : body;
  const bytes = new Uint8Array(1 + rest.length);
  bytes[0] = hdr; bytes.set(rest, 1);
  return hide(clean, bytes, spread);
}

async function decode(text, keyStr, forcedCipher) {
  const bytes = extractBytes(text);
  if (bytes.length === 0) return { text: '', mode: null, xform: null };
  const { x, c } = splitHeader(bytes[0]);
  const xform = XFORM_INV[x];
  if (!xform) throw new Error('Unknown encoding layer in header. The data may be corrupt.');
  let cipher = CIPHER_INV[c];
  if (forcedCipher && forcedCipher !== 'auto') cipher = forcedCipher;
  if (!cipher) throw new Error('Unknown or retired cipher in header (CBC and CTR were removed).');
  let body = bytes.slice(1);
  if (cipher !== 'PLAIN') {
    if (!keyStr) throw new Error('This message is encrypted. Enter the key to read it.');
    try { body = await cipherDecrypt(body, keyStr, cipher); }
    catch (e) { throw new Error('Decryption failed. Incorrect key or corrupted data.'); }
  }
  try { return { text: td(await XFORMS[xform].inv(body)), mode: cipher, xform }; }
  catch { throw new Error('Could not undo the ' + xform + ' layer. The data may be corrupt.'); }
}



// ══════════════════════════════════════════════════════════════
//  VERIFIED ENCODE: decode the result and compare it to the input
// ══════════════════════════════════════════════════════════════
// Lone surrogates cannot be written as UTF-8, so they would silently turn into U+FFFD.
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
function sanitizeText(t) {
  const fixed = t.replace(LONE_SURROGATE, '\uFFFD');
  return { text: fixed, fixes: fixed === t ? [] : ['broken characters replaced with U+FFFD'] };
}

async function encodeChecked(carrier, text, keyStr, cipher, xform, spread) {
  let out = await encode(carrier, text, keyStr, cipher, xform, spread);
  let back = await decode(out, keyStr, 'auto');
  if (back.text === text) return { out, fixes: [], verified: true };

  const { text: repaired, fixes } = sanitizeText(text);
  if (repaired !== text) {
    out = await encode(carrier, repaired, keyStr, cipher, xform, spread);
    back = await decode(out, keyStr, 'auto');
    if (back.text === repaired) return { out, fixes, verified: true };
  }
  throw new Error('Check failed: the encoded text does not decode back to your message, so no output was made.');
}
