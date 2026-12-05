import * as sep from './sep-crypto.js';
import { writeFileSync, mkdirSync } from 'fs';

mkdirSync('../vectors', { recursive: true });

const enc = new TextEncoder();

// Two payloads: ascii-ish text and one with multi-byte UTF-8 + binary-like bytes
const payloadA = enc.encode("Hello, SEP Native World! This is a deterministic test payload for cross-validation.\n1234567890");
const payloadB = new Uint8Array([...enc.encode("Ünïcödé pässwörd tëst 🔐🗝️ — binary follows: ")].concat([0,1,2,3,254,255,127,128,10,13,0,0,9]));

const passwordAscii = "Correct-Horse-Battery-Staple-42";
const passwordUnicode = "pässwörd-Ünïcödé-🔐-test";
const password2 = "second-layer-password-99";

// Fixed key bytes (1024 random bytes) - shared across sep_key/both vectors
const keyBytes = sep.generateRandomKey();
writeFileSync('../vectors/key.bin', Buffer.from(keyBytes));

// Also write it using the SAME UTF16LE+BOM encoding the web app uses, so C++ can test decodeKeyFile against a REAL reference-encoded .sep file
function encodeKeyUTF16(bytes) {
	const buf = new ArrayBuffer(bytes.length + 2);
	const view = new DataView(buf);
	view.setUint16(0, 0xFEFF, true);
	for (let i = 0; i < bytes.length; i += 2)
		view.setUint16(2 + i, (bytes[i] << 8) | (bytes[i + 1] || 0), true);
	return Buffer.from(buf);
}
writeFileSync('../vectors/key.sep', encodeKeyUTF16(keyBytes));

function b64(bytes) { return Buffer.from(bytes).toString('base64'); }
const keyB64 = b64(keyBytes); // matches btoa(ks) in the web app

const manifest = [];

async function addVector(name, ext, plaintext, cipherBytes, note) {
	const fname = `${name}.enc.bin`;
	writeFileSync(`../vectors/${fname}`, Buffer.from(cipherBytes));
	writeFileSync(`../vectors/${name}.plain.bin`, Buffer.from(plaintext));
	manifest.push({ name, ext, note, cipherFile: fname, plainFile: `${name}.plain.bin`, cipherLen: cipherBytes.length, plainLen: plaintext.length });
	console.log(`[ok] ${name}: plain=${plaintext.length}B cipher=${cipherBytes.length}B`);
}

// 1. sep_key -- encryptSEP(data, ext, btoa(keyBytes))
{
	const c = await sep.encryptSEP(payloadA, ".txt", keyB64);
	await addVector('sep_key', '.txt', payloadA, c, 'SEP only, key file (as base64 password)');
}

// 2. sep_pwd -- encryptSEP(data, ext, pwd)
{
	const c = await sep.encryptSEP(payloadB, ".bin", passwordUnicode);
	await addVector('sep_pwd', '.bin', payloadB, c, 'SEP only, unicode password');
}

// 3. aes_pwd -- encryptAES(data, pwd)  (no ext embedded)
{
	const c = await sep.encryptAES(payloadA, passwordAscii);
	await addVector('aes_pwd', '', payloadA, c, 'AES only, ascii password, no ext embedded');
}

// 4. both -- encryptFile(data, ext, pwd + btoa(keyBytes))
{
	const combined = passwordAscii + keyB64;
	const c = await sep.encryptFile(payloadB, ".dat", combined, sep.REQUIRED_KEY_LENGTH);
	await addVector('both', '.dat', payloadB, c, 'Double layer key+password combined string');
}

// 5. both_pwd same -- encryptFile(data, ext, pwd)
{
	const c = await sep.encryptFile(payloadA, ".md", passwordUnicode);
	await addVector('both_pwd_same', '.md', payloadA, c, 'Double layer single password both layers');
}

// 6. both_pwd different -- encryptAES(encryptSEP(data, ext, pwd1), pwd2)
{
	const inner = await sep.encryptSEP(payloadB, ".log", passwordAscii);
	const c = await sep.encryptAES(inner, password2);
	await addVector('both_pwd_diff', '.log', payloadB, c, 'Double layer two different passwords');
}

writeFileSync('../vectors/manifest.json', JSON.stringify({
	passwordAscii, passwordUnicode, password2, keyB64,
	vectors: manifest
}, null, 2));

console.log('Manifest written.');
