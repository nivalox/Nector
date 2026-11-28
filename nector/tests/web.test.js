// Run with: node tests/web.test.js  (needs Node 18+). Loads web/js/core.js, no browser needed.
// AES-GCM-SIV is skipped because it loads a library from esm.sh at runtime.
const fs = require('fs'), vm = require('vm'), path = require('path');
const src = fs.readFileSync(path.join(__dirname, '../web/js/core.js'), 'utf8');
vm.runInThisContext(src + '\nglobalThis.N = { encode, decode, XFORM, XFORMS, gcmKey, te, toVariationSelector, extractBytes, stripVS, countHiddenBytes };');
const { encode, decode, XFORM, gcmKey, te, toVariationSelector, countHiddenBytes } = globalThis.N;

(async () => {
  let fails = 0;
  const ok = (c, m) => { if (!c) { fails++; console.log('FAIL', m); } };
  const long = 'The quick brown fox ' + Array.from({ length: 200 }, (_, i) => String.fromCharCode(33 + i % 90)).join('') + ' \u4f60\u597d \u{1F680}';
  const carriers = ['\u{1F41D}', 'hello', '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}x\u200B', '\u200B\u2800'];

  for (const x of Object.keys(XFORM)) for (const spread of [false, true]) for (const key of ['', 'k3y!']) for (const c of carriers) {
    const r = await decode(await encode(c, long, key, 'GCM', x, spread), key, 'auto');
    ok(r.text === long, `round trip ${x} spread=${spread} key=${!!key} carrier=${JSON.stringify(c)}`);
  }

  const fam = '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}x';
  ok((await encode(fam, 'secret message', '', 'GCM', 'text', true)).startsWith(fam.slice(0, 8)), 'spread keeps zwj emoji whole');

  const rep = 'the same words again and again '.repeat(20);
  const plain = await encode('x', rep, '', 'GCM', 'text', false);
  const comp = await encode('x', rep, '', 'GCM', 'deflate', false);
  ok(countHiddenBytes(comp) < countHiddenBytes(plain), 'deflate shrinks long text');
  await encode('x', 'hi', '', 'GCM', 'deflate', false);
  ok(encode.lastLayer === 'text', 'deflate falls back when not smaller');

  const k = await gcmKey('old'), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, te(btoa('legacy hi'))));
  const legacy = 'x' + [...new Uint8Array([4, ...iv, ...ct])].map(toVariationSelector).join('');
  ok((await decode(legacy, 'old', 'auto')).text === 'legacy hi', 'legacy 0x04 message');

  let msg = ''; try { await decode(await encode('x', 'a', 'pw', 'GCM', 'text', false), '', 'auto'); } catch (e) { msg = e.message; }
  ok(/encrypted/.test(msg), 'missing key error');
  msg = ''; try { await decode(await encode('x', 'a', 'pw', 'GCM', 'text', false), 'bad', 'auto'); } catch (e) { msg = e.message; }
  ok(/Decryption failed/.test(msg), 'wrong key error');

  console.log(fails ? `${fails} failures` : 'all web checks passed');
  process.exit(fails ? 1 : 0);
})();
