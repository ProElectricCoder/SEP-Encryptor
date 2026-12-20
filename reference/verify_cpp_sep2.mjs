// Cross-check the built `sep` CLI against sep2-crypto.js in BOTH directions.
// Run: node reference/verify_cpp_sep2.mjs [path/to/sep]
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import nodeCrypto from 'node:crypto';
import { encryptSEP2, decryptSEP2 } from './sep2-crypto.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const sep = process.argv[2] || join(root, 'build', 'sep');
const keyBin = new Uint8Array(readFileSync(join(root, 'vectors', 'key.bin')));
const keySep = join(root, 'vectors', 'key.sep');
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
let failed = 0;
const ok = (c, n) => { console.log(c ? 'ok  ' : 'FAIL', n); if (!c) failed++; };

const dir = mkdtempSync(join(tmpdir(), 'sep2x-'));
const PW = 'cross \u00e9\u2603 pass';
for (const suite of ['chacha', 'hmac', 'aes']) {
	for (const mode of ['pw', 'key', 'both']) {
		const data = new Uint8Array(nodeCrypto.randomBytes(150000));
		const name = `f_${suite}_${mode}.dat`;
		const outDir = join(dir, `o_${suite}_${mode}`);
		writeFileSync(join(dir, name), data);
		const args = ['encrypt', join(dir, name), '-s', 'sep2', '--suite', suite, '-o', outDir];
		if (mode !== 'key') args.push('-p', PW);
		if (mode !== 'pw') args.push('-k', keySep);
		execFileSync(sep, args, { stdio: 'pipe' });
		const enc = new Uint8Array(readFileSync(join(outDir, readdirSync(outDir)[0])));
		const creds = { ...(mode !== 'key' ? { password: PW } : {}), ...(mode !== 'pw' ? { keyBytes: keyBin } : {}) };
		const dec = await decryptSEP2(enc, creds);
		ok(eq(dec.data, data) && dec.ext === '.dat', `C++ encrypt -> JS decrypt [${suite}, ${mode}]`);

		// JS encrypt -> CLI decrypt
		const suiteId = { chacha: 1, hmac: 2, aes: 3 }[suite];
		const jsEnc = await encryptSEP2(data, '.dat', creds, { suite: suiteId, iterations: 50000 });
		const encName = `js_${suite}_${mode}.enc`;
		writeFileSync(join(dir, encName), jsEnc);
		const outDir2 = join(dir, `d_${suite}_${mode}`);
		const dargs = ['decrypt', join(dir, encName), '-o', outDir2];
		if (mode !== 'key') dargs.push('-p', PW);
		if (mode !== 'pw') dargs.push('-k', keySep);
		execFileSync(sep, dargs, { stdio: 'pipe' });
		const back = new Uint8Array(readFileSync(join(outDir2, readdirSync(outDir2)[0])));
		ok(eq(back, data), `JS encrypt -> C++ CLI decrypt [${suite}, ${mode}]`);
	}
}
console.log(failed ? `\n${failed} FAILED` : '\nall cross-language SEP2 checks passed');
process.exit(failed ? 1 : 0);
