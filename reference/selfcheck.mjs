import * as sep from './sep-crypto.js';
import { readFileSync } from 'fs';
const m = JSON.parse(readFileSync('../vectors/manifest.json'));
const keyB64 = m.keyB64;

function eq(a,b){ if(a.length!==b.length) return false; for(let i=0;i<a.length;i++) if(a[i]!==b[i]) return false; return true; }

async function check(name, decryptFn) {
	const v = m.vectors.find(x=>x.name===name);
	const cipher = new Uint8Array(readFileSync(`../vectors/${v.cipherFile}`));
	const expectedPlain = new Uint8Array(readFileSync(`../vectors/${v.plainFile}`));
	const res = await decryptFn(cipher);
	const data = res.data ?? res;
	const ok = eq(data, expectedPlain);
	console.log(name, ok ? 'OK' : 'MISMATCH', 'ext=', res.ext ?? '(n/a)');
	if(!ok) process.exitCode = 1;
}

await check('sep_key', c => sep.decryptSEP(c, keyB64));
await check('sep_pwd', c => sep.decryptSEP(c, m.passwordUnicode));
await check('aes_pwd', async c => ({ data: await sep.decryptAES(c, m.passwordAscii), ext: '' }));
await check('both', c => sep.decryptFile(c, m.passwordAscii + keyB64));
await check('both_pwd_same', c => sep.decryptFile(c, m.passwordUnicode));
await check('both_pwd_diff', async c => {
	const inner = await sep.decryptAES(c, m.password2);
	return await sep.decryptSEP(inner, m.passwordAscii);
});
console.log('done');
