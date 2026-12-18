// WASM 冒烟：Node 中调用 lkv_meta_key，与 host 生成的 fixture 对比。
const fs = require('fs');
const path = require('path');

(async () => {
  const wasmPath = process.argv[2] || path.join(__dirname, 'target/wasm32-unknown-unknown/release/linkee_vault_wasm.wasm');
  const fixturePath = process.argv[3] || '/tmp/fixture.json';
  const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmPath), {});
  const e = instance.exports;
  const mem = () => new Uint8Array(e.memory.buffer);
  const put = (bytes) => {
    const p = e.lkv_alloc(bytes.length);
    mem().set(bytes, p);
    return { p, n: bytes.length };
  };
  const b64 = (s) => Buffer.from(s, 'base64');
  const enc = (s) => Buffer.from(s, 'utf8');
  const pw = put(enc(fixture.password));
  const salt = put(b64(fixture.salt));
  const acct = put(enc(fixture.account));
  const wrap = put(b64(fixture.meta_wrap));
  const out = e.lkv_meta_key(pw.p, pw.n, salt.p, salt.n, fixture.m, fixture.t, fixture.p,
    acct.p, acct.n, wrap.p, wrap.n);
  let end = out;
  while (mem()[end] !== 0) end++;
  const text = new TextDecoder().decode(mem().slice(out, end));
  e.lkv_free_string(out);
  const v = JSON.parse(text);
  if (v.error) { console.error('ERROR', v.error); process.exit(1); }
  if (v.meta_key_b64 !== fixture.expected_meta_key) {
    console.error('MISMATCH', v.meta_key_b64, fixture.expected_meta_key); process.exit(1);
  }
  console.log('WASM_META_KEY_OK');
})();
