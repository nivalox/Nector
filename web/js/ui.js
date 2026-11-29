// ══════════════════════════════════════════════════════════════
//  KEY GENERATOR
// ══════════════════════════════════════════════════════════════
function generateKey() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  // base62-ish encoding
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!@#$%^&*';
  let key = '';
  for (const b of bytes) key += chars[b % chars.length];
  const input = document.getElementById('enc-key');
  input.value = key;
  input.type = 'text';
  onKeyInput();
  onEncodeInput();
  // flash
  input.style.borderColor = 'var(--cyan)';
  input.style.boxShadow = '0 0 0 3px var(--cyan-glow)';
  setTimeout(() => { input.style.borderColor = ''; input.style.boxShadow = ''; }, 800);
}

function toggleKeyViz(inputId) {
  const el = document.getElementById(inputId);
  el.type = el.type === 'password' ? 'text' : 'password';
}

// ══════════════════════════════════════════════════════════════
//  SECURITY BAR
// ══════════════════════════════════════════════════════════════
function scorePassword(pw) {
  if (!pw) return { score: 0, label: '', color: '' };
  let s = 0;
  if (pw.length >= 8)  s += 15;
  if (pw.length >= 12) s += 15;
  if (pw.length >= 16) s += 10;
  if (pw.length >= 24) s += 10;
  if (/[a-z]/.test(pw)) s += 5;
  if (/[A-Z]/.test(pw)) s += 10;
  if (/[0-9]/.test(pw)) s += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) s += 15;
  // uniqueness
  const unique = new Set(pw).size;
  s += Math.min(10, Math.floor(unique / 3));
  // common patterns penalize
  if (/^(password|123|abc|qwerty|letmein|admin|welcome)/i.test(pw)) s = Math.max(0, s - 40);
  if (/^(.)\1+$/.test(pw)) s = 2; // all same char
  s = Math.min(100, s);

  let label, color;
  if (s <= 10)      { label = '🔓 Trivial - don\'t use this'; color = '#f87171'; }
  else if (s <= 25) { label = '⚠️ Very weak'; color = '#f87171'; }
  else if (s <= 45) { label = '🟠 Weak'; color = '#fb923c'; }
  else if (s <= 60) { label = '🟡 Fair'; color = '#fbbf24'; }
  else if (s <= 80) { label = '🟢 Strong'; color = '#4ade80'; }
  else              { label = '🔒 Excellent'; color = '#f4e2a0'; }
  return { score: s, label, color };
}

function onKeyInput() {
  const pw = document.getElementById('enc-key').value;
  const { score, label, color } = scorePassword(pw);
  const bar     = document.getElementById('sec-bar');
  const verdict = document.getElementById('sec-verdict');
  if (!pw) {
    bar.style.width = '0%';
    verdict.textContent = '';
    return;
  }
  bar.style.width   = score + '%';
  bar.style.background = color;
  verdict.textContent  = label;
  verdict.style.color  = color;
}

// ══════════════════════════════════════════════════════════════
//  MODE STATE
// ══════════════════════════════════════════════════════════════
let currentAesMode = 'GCM';
let currentDecMode = 'auto';
let currentXform = 'text';

const MODE_INFO = {
  GCM:     { label: 'AES-GCM', desc: 'Authenticated encryption. Decryption fails if the data was changed. Recommended.' },
  GCM_SIV: { label: 'AES-GCM-SIV', desc: 'Authenticated and nonce-misuse resistant. Safer if a nonce is ever reused. Loads a small library on first use.' },
};
const XFORM_INFO = {
  text: 'No encoding layer.', base64: 'Base64 adds about 33% to the hidden size.', base32: 'Base32 adds about 60% to the hidden size.',
  deflate: 'Compresses first, and only if that makes it shorter. Best for longer messages.',
  hex: 'Hex doubles the hidden size.', binary: 'Binary makes the hidden size 8x larger.', rot13: 'ROT13 shifts letters only. Obfuscation, not security.',
  reverse: 'Reverses the byte order. Obfuscation, not security.',
};

function setAesMode(mode, btn) {
  currentAesMode = mode;
  document.querySelectorAll('.mode-pill[id^="mpill-"]').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('enc-mode-badge').textContent = MODE_INFO[mode].label;
  const infoBox = document.getElementById('mode-info');
  infoBox.textContent = MODE_INFO[mode].desc;
  infoBox.style.display = 'block';
  onEncodeInput();
}

function setXform(x, btn) {
  currentXform = x;
  document.querySelectorAll('.mode-pill[id^="xpill-"]').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  const infoBox = document.getElementById('mode-info');
  infoBox.textContent = XFORM_INFO[x];
  infoBox.style.display = 'block';
  onEncodeInput();
}

function setDecMode(mode, btn) {
  currentDecMode = mode;
  document.querySelectorAll('.mode-pill[id^="dpill-"]').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  onDecodeInput();
}

// ══════════════════════════════════════════════════════════════
//  PICKER
// ══════════════════════════════════════════════════════════════
const INVISIBLE = {
  '\u200B': 'ZWSP', '\u200C': 'ZWNJ', '\u200D': 'ZWJ', '\u2060': 'Word joiner', '\uFEFF': 'BOM',
  '\u00AD': 'Soft hyphen', '\u2800': 'Braille blank', '\u3164': 'Hangul filler', '\u115F': 'Hangul lead filler',
  '\u034F': 'CGJ', '\u2062': 'Invisible times', '\u2063': 'Invisible sep', '\u200E': 'LRM', '\u200F': 'RLM',
};
const PICKERS = {
  emoji: [
    '🐝','🍯','🌻','🐞','🦋','🌼','🌷','🌸','🍀','🌿',
    '😀','😂','🥰','😎','🤔','😅','😏','🥹','😤','🤯',
    '👍','👎','👏','🤝','🙌','🫶','🎉','🎂','🔥','💯',
    '🚀','👀','💀','🎯','🏆','💎','🍕','🍔','🌮','🍜',
    '🍣','🍩','🍺','☕','🌈','🌞','🌙','⭐','🌊','🐶',
    '🐱','🦊','🐼','🦁','🐧','🐢','🔮','💡','🎸','📱',
    '📦','🗡️','🕵️','🌀','🔑','💌','🛸',
  ],
  lower: [...'abcdefghijklmnopqrstuvwxyz'],
  upper: [...'ABCDEFGHIJKLMNOPQRSTUVWXYZ'],
  digit: [...'0123456789'],
  invisible: Object.keys(INVISIBLE),
};
PICKERS.all = [...PICKERS.emoji, ...PICKERS.lower, ...PICKERS.upper, ...PICKERS.digit];

let currentPickerKey = 'all';
function showPicker(key, btn) {
  currentPickerKey = key;
  document.querySelectorAll('.picker-tab').forEach(t => t.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('picker-note').textContent = key === 'invisible'
    ? 'Invisible carriers look empty once chosen. Some apps strip certain invisible characters, so test where you plan to paste.' : '';
  renderPicker();
}

function renderPicker() {
  const grid    = document.getElementById('picker-grid');
  const carrier = document.getElementById('enc-carrier').value;
  const query   = document.getElementById('picker-search').value.toLowerCase();
  grid.innerHTML = '';
  let items = PICKERS[currentPickerKey];
  if (query) items = items.filter(i => i.toLowerCase().includes(query) || (INVISIBLE[i] || '').toLowerCase().includes(query));
  items.forEach(item => {
    const btn = document.createElement('button');
    const name = INVISIBLE[item];
    btn.className = 'picker-item' + (name ? ' named' : '') + (item === carrier ? ' selected' : '');
    btn.textContent = name || item;
    btn.title = name ? `Use ${name} (U+${item.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}) as carrier` : `Use "${item}" as carrier`;
    btn.onclick = () => { document.getElementById('enc-carrier').value = item; renderPicker(); onEncodeInput(); };
    grid.appendChild(btn);
  });
}

// ══════════════════════════════════════════════════════════════
//  UI HELPERS
// ══════════════════════════════════════════════════════════════
function switchMode(mode) {
  document.getElementById('panel-encode').style.display = mode === 'encode' ? '' : 'none';
  document.getElementById('panel-decode').style.display = mode === 'decode' ? '' : 'none';
  document.getElementById('tab-encode').classList.toggle('active', mode === 'encode');
  document.getElementById('tab-decode').classList.toggle('active', mode === 'decode');
  const panel = document.getElementById('panel-' + mode);
  panel.classList.remove('enter'); void panel.offsetWidth; panel.classList.add('enter');
}

function showError(id, msg) {
  const el = document.getElementById(id);
  el.textContent = msg;
  el.style.display = msg ? 'block' : 'none';
}

function setOutput(id, text, isEmpty) {
  const el = document.getElementById(id);
  const wasFilled = el.dataset.filled === '1';
  el.dataset.filled = isEmpty ? '' : '1';
  if (!isEmpty && !wasFilled) { el.classList.remove('fresh'); void el.offsetWidth; el.classList.add('fresh'); }
  if (isEmpty) {
    el.innerHTML = `<span style="color:var(--text-dim);font-family:'Syne',sans-serif;font-size:0.85rem;">${text}</span>`;
  } else {
    el.textContent = text;
  }
}

function setStats(id, parts) {
  const el = document.getElementById(id);
  el.innerHTML = parts.map(([label, val, cls]) =>
    `<span class="stat${cls?' '+cls:''}">${label}: <strong>${val}</strong></span>`
  ).join('');
}

function showDetectionBadge(hdr) {
  const wrap = document.getElementById('dec-detection-wrap');
  const hint = document.getElementById('dec-key-hint');
  if (!hdr) { wrap.innerHTML = ''; hint.style.display = 'none'; return; }
  const cipher = CIPHER_INV[hdr.c], xform = XFORM_INV[hdr.x];
  const MAP = {
    PLAIN:   { cls: 'plain',       text: 'Plain text, no encryption' },
    GCM:     { cls: 'aes-gcm',     text: 'AES-256-GCM detected' },
    GCM_SIV: { cls: 'aes-gcm-siv', text: 'AES-256-GCM-SIV detected' },
  };
  const b = MAP[cipher] || { cls: 'none', text: 'Unknown or retired cipher' };
  const layer = xform && xform !== 'text' ? ' + ' + xform + ' layer' : '';
  wrap.innerHTML = `<div class="detection-badge ${b.cls}" style="margin-bottom:10px;">${b.text}${layer}</div>`;
  if (cipher !== 'PLAIN') {
    hint.textContent = 'required';
    hint.style.display = 'inline';
    hint.style.background = 'var(--red-glow)';
    hint.style.borderColor = 'var(--red)';
    hint.style.color = 'var(--red)';
  } else {
    hint.style.display = 'none';
  }
}

// ══════════════════════════════════════════════════════════════
//  ENCODE
// ══════════════════════════════════════════════════════════════
let encodeTimer = null;
async function onEncodeInput() {
  clearTimeout(encodeTimer);
  encodeTimer = setTimeout(_doEncode, 60);
}

async function _doEncode() {
  const message = document.getElementById('enc-message').value;
  const carrier = document.getElementById('enc-carrier').value;
  const key     = document.getElementById('enc-key').value;
  const spread  = document.getElementById('enc-spread').checked;
  renderPicker();
  showError('enc-error', '');

  if (!stripVS(carrier)) {
    setOutput('enc-output', 'Encoded text will appear here…', true);
    setStats('enc-stats', []);
    setActions('enc', false);
    return;
  }
  try {
    const { out: result, fixes } = await encodeChecked(carrier, message, key, currentAesMode, currentXform, spread);
    setOutput('enc-output', result, false);
    const hidden  = countHiddenBytes(result);
    const visible = visibleLength(result);
    const isEnc   = !!key;
    setStats('enc-stats', [
      ['visible', visible],
      ['hidden bytes', hidden],
      ['mode', isEnc ? MODE_INFO[currentAesMode].label : 'plain', isEnc ? 'cyan' : ''],
      ['encoding', encode.lastLayer || currentXform],
        ['check', fixes.length ? 'fixed: ' + fixes.join(', ') : 'passed', fixes.length ? '' : 'green'],
      ['spread', spread ? (visibleLength(carrier) > 1 ? 'on' : 'needs 2+ carrier chars') : 'off'],
    ]);
    setActions('enc', true);
  } catch (e) {
    setOutput('enc-output', 'Encoded text will appear here…', true);
    showError('enc-error', '⚠ ' + e.message);
    setStats('enc-stats', []);
    setActions('enc', false);
  }
}

// ══════════════════════════════════════════════════════════════
//  DECODE
// ══════════════════════════════════════════════════════════════
let decodeTimer = null;
async function onDecodeInput() {
  clearTimeout(decodeTimer);
  decodeTimer = setTimeout(_doDecode, 80);
}

async function _doDecode() {
  const text = document.getElementById('dec-input').value;
  const key  = document.getElementById('dec-key').value;
  showError('dec-error', '');

  if (!text.trim()) {
    setOutput('dec-output', 'Decoded message will appear here…', true);
    setStats('dec-stats', []);
    showDetectionBadge(null);
    setActions('dec', false);
    return;
  }

  const rawBytes = extractBytes(text);
  showDetectionBadge(rawBytes.length ? splitHeader(rawBytes[0]) : null);

  try {
    const { text: result, mode, xform } = await decode(text, key, currentDecMode);
    const hidden = countHiddenBytes(text);

    if (result) {
      setOutput('dec-output', result, false);
      setStats('dec-stats', [
        ['hidden bytes', hidden],
        ['message length', result.length],
        ['mode', mode === 'PLAIN' ? 'plain' : (MODE_INFO[mode]?.label || mode), 'cyan'],
        ['encoding', xform || 'text'],
      ]);
      setActions('dec', true);
    } else {
      setOutput('dec-output', 'No hidden data found in this text.', true);
      setStats('dec-stats', []);
      setActions('dec', false);
    }
  } catch (e) {
    setOutput('dec-output', 'Decoded message will appear here…', true);
    showError('dec-error', '⚠ ' + e.message);
    setStats('dec-stats', []);
    setActions('dec', false);
  }
}

// ══════════════════════════════════════════════════════════════
//  COPY
// ══════════════════════════════════════════════════════════════
async function copyOutput(outputId, btnId) {
  const el  = document.getElementById(outputId);
  const btn = document.getElementById(btnId);
  try {
    await navigator.clipboard.writeText(el.textContent);
    btn.textContent = 'Copied!';
    btn.classList.add('copied');
    setTimeout(() => { btn.textContent = 'Copy'; btn.classList.remove('copied'); }, 2000);
  } catch {
    btn.textContent = 'Failed';
    setTimeout(() => { btn.textContent = 'Copy'; }, 2000);
  }
}

function setActions(prefix, on) {
  const wrap = document.getElementById(prefix + '-actions');
  if (wrap) wrap.parentElement.classList.toggle('has-output', !!on);
}

// ══════════════════════════════════════════════════════════════
//  SAVE TO FILE
// ══════════════════════════════════════════════════════════════
function saveOutput(outputId, btnId, filename) {
  const el  = document.getElementById(outputId);
  const btn = document.getElementById(btnId);
  if (!el.dataset.filled) return;
  try {
    const blob = new Blob([el.textContent], { type: 'text/plain;charset=utf-8' });
    const url  = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    btn.textContent = 'Saved!';
    btn.classList.add('saved');
  } catch {
    btn.textContent = 'Failed';
  }
  setTimeout(() => { btn.textContent = 'Save'; btn.classList.remove('saved'); }, 2000);
}

// ══════════════════════════════════════════════════════════════
//  LOADER
// ══════════════════════════════════════════════════════════════
(function () {
  const loader = document.getElementById('loader');
  const started = performance.now();
  const MIN_MS = 1100;
  let finished = false;
  function finish() {
    if (finished) return; finished = true;
    const wait = Math.max(0, MIN_MS - (performance.now() - started));
    setTimeout(() => {
      document.documentElement.classList.remove('loading');
      if (loader) { loader.classList.add('done'); setTimeout(() => loader.remove(), 700); }
    }, wait);
  }
  const fontsReady = document.fonts && document.fonts.ready ? Promise.race([document.fonts.ready, new Promise(r => setTimeout(r, 2500))]) : Promise.resolve();
  const loaded = document.readyState === 'complete' ? Promise.resolve() : new Promise(r => window.addEventListener('load', r, { once: true }));
  Promise.all([fontsReady, loaded]).then(finish);
  setTimeout(finish, 3500);
})();

// ── Init ───────────────────────────────────────────────────────
renderPicker();
onEncodeInput();
