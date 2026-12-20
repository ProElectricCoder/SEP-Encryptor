// Run: node reference/sep2-test.mjs
import nodeCrypto from 'node:crypto';
import {
	SUITE, HEADER_LEN, TAG_LEN, encryptSEP2, decryptSEP2, isSEP2,
	chacha20poly1305Seal, chacha20poly1305Open,
} from './sep2-crypto.js';

let failed = 0;
const ok = (cond, name) => { if (!cond) { failed++; console.log('FAIL', name); } else console.log('ok  ', name); };
const rnd = (n) => new Uint8Array(nodeCrypto.randomBytes(n));
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const hex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const throwsAsync = async (fn) => { try { await fn(); return false; } catch { return true; } };

// --- 1. ChaCha20-Poly1305: RFC 8439 section 2.8.2 known answer ---------------
{
	const key = hex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
	const nonce = hex('070000004041424344454647');
	const aad = hex('50515253c0c1c2c3c4c5c6c7');
	const pt = new TextEncoder().encode(
		"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
	const sealed = chacha20poly1305Seal(key, nonce, aad, pt);
	const tag = Buffer.from(sealed.subarray(sealed.length - 16)).toString('hex');
	ok(tag === '1ae10b594f09e26a7e902ecbd0600691', 'RFC 8439 2.8.2 tag');
}

// --- 2. JS ChaCha20-Poly1305 vs OpenSSL (node) for many sizes ---------------
for (const n of [0, 1, 15, 16, 17, 63, 64, 65, 1000, 4096, 70000]) {
	const key = rnd(32), nonce = rnd(12), aad = rnd(n % 40), pt = rnd(n);
	const c = nodeCrypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
	c.setAAD(aad);
	const ref = Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
	const mine = chacha20poly1305Seal(key, nonce, aad, pt);
	ok(eq(new Uint8Array(ref), mine), `chacha seal matches OpenSSL (${n} B)`);
	const opened = chacha20poly1305Open(key, nonce, aad, mine);
	ok(opened && eq(opened, pt), `chacha open round-trip (${n} B)`);
}

// --- 3. Full container round trips, all suites ------------------------------
const FAST = 1000; // PBKDF2 iterations, tests only
const keyfile = rnd(1024);
const suites = [SUITE.CHACHA20_POLY1305, SUITE.HMAC_CTR, SUITE.AES_256_GCM];
const creds = [
	{ password: 'correct horse battery staple' },
	{ keyBytes: keyfile },
	{ password: 'p\u00e4ssw\u00f6rd \u2603', keyBytes: keyfile },
];
for (const suite of suites) {
	for (const c of creds) {
		for (const size of [0, 1, 1023, 1024, 1025, 3000, 5000]) {
			const data = rnd(size);
			const encd = await encryptSEP2(data, '.txt', c, { suite, iterations: FAST, chunkLog2: 10 });
			const out = await decryptSEP2(encd, c);
			ok(isSEP2(encd) && eq(out.data, data) && out.ext === '.txt' && out.suite === suite,
				`suite ${suite} ${Object.keys(c).join('+')} size ${size}`);
		}
	}
}

// --- 4. Negative tests -------------------------------------------------------
for (const suite of suites) {
	const c = { password: 'secret' };
	const data = rnd(3500);
	const encd = await encryptSEP2(data, '.bin', c, { suite, iterations: FAST, chunkLog2: 10 });
	const chunk = 1024 + TAG_LEN;

	ok(await throwsAsync(() => decryptSEP2(encd, { password: 'wrong' })), `suite ${suite}: wrong password rejected`);

	for (const pos of [0, 5, 6, 8, 12, 28, 35, HEADER_LEN, HEADER_LEN + 100, encd.length - 1]) {
		const bad = encd.slice(); bad[pos] ^= 1;
		ok(await throwsAsync(() => decryptSEP2(bad, c)), `suite ${suite}: bit flip at ${pos} rejected`);
	}

	ok(await throwsAsync(() => decryptSEP2(encd.slice(0, encd.length - 5), c)), `suite ${suite}: truncated tail rejected`);
	ok(await throwsAsync(() => decryptSEP2(encd.slice(0, HEADER_LEN + chunk), c)), `suite ${suite}: dropped final chunks rejected`);

	const swapped = encd.slice();
	swapped.set(encd.subarray(HEADER_LEN, HEADER_LEN + chunk), HEADER_LEN + chunk);
	swapped.set(encd.subarray(HEADER_LEN + chunk, HEADER_LEN + 2 * chunk), HEADER_LEN);
	ok(await throwsAsync(() => decryptSEP2(swapped, c)), `suite ${suite}: reordered chunks rejected`);

	ok(await throwsAsync(() => decryptSEP2(encd, { keyBytes: keyfile })), `suite ${suite}: missing password rejected`);
}

// --- 5. Uniqueness: same input, same password => different file -------------
{
	const d = rnd(100), c = { password: 'x' };
	const a = await encryptSEP2(d, '', c, { iterations: FAST });
	const b = await encryptSEP2(d, '', c, { iterations: FAST });
	ok(!eq(a, b), 'two encryptions of the same data differ (random salt/nonce)');
}

console.log(failed ? `\n${failed} FAILED` : '\nall SEP2 JS tests passed');
process.exit(failed ? 1 : 0);
