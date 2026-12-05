import * as sep from './sep-crypto.js';
import { readFileSync } from 'fs';

function eq(a,b){ if(a.length!==b.length) return false; for(let i=0;i<a.length;i++) if(a[i]!==b[i]) return false; return true; }

const PASSWORD_ASCII = "Correct-Horse-Battery-Staple-42";
const PASSWORD_UNICODE = "pässwörd-Ünïcödé-🔐-test";
const PASSWORD2 = "second-layer-password-99";
const rawKey = new Uint8Array(readFileSync('../vectors/key.bin'));
const keyB64 = Buffer.from(rawKey).toString('base64');

const payloadA = new Uint8Array(readFileSync('../vectors/sep_key.plain.bin'));
const payloadB = new Uint8Array(readFileSync('../vectors/sep_pwd.plain.bin'));

let fail = 0;
async function check(name, decryptFn, expected) {
	try {
		const res = await decryptFn();
		const data = res.data ?? res;
		const ok = eq(data, expected);
		console.log(name, ok ? 'OK' : 'MISMATCH', res.ext !== undefined ? `ext=${res.ext}` : '');
		if (!ok) fail++;
	} catch (e) {
		console.log(name, 'THREW:', e.message);
		fail++;
	}
}

await check('cpp_sep_key', async () => sep.decryptSEP(new Uint8Array(readFileSync('../vectors/cpp_sep_key.enc.bin')), keyB64), payloadA);
await check('cpp_sep_pwd', async () => sep.decryptSEP(new Uint8Array(readFileSync('../vectors/cpp_sep_pwd.enc.bin')), PASSWORD_UNICODE), payloadB);
await check('cpp_aes_pwd', async () => ({ data: await sep.decryptAES(new Uint8Array(readFileSync('../vectors/cpp_aes_pwd.enc.bin')), PASSWORD_ASCII) }), payloadA);
await check('cpp_both', async () => sep.decryptFile(new Uint8Array(readFileSync('../vectors/cpp_both.enc.bin')), PASSWORD_ASCII + keyB64), payloadB);
await check('cpp_both_pwd_same', async () => sep.decryptFile(new Uint8Array(readFileSync('../vectors/cpp_both_pwd_same.enc.bin')), PASSWORD_UNICODE), payloadA);
await check('cpp_both_pwd_diff', async () => {
	const inner = await sep.decryptAES(new Uint8Array(readFileSync('../vectors/cpp_both_pwd_diff.enc.bin')), PASSWORD2);
	return await sep.decryptSEP(inner, PASSWORD_ASCII);
}, payloadB);

console.log(fail === 0 ? '\nALL CPP->JS CHECKS PASSED' : '\nSOME CHECKS FAILED');
process.exit(fail === 0 ? 0 : 1);
