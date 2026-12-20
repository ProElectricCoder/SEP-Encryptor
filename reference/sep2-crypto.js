/*
 * sep2-crypto.js - SEP2: the strong SEP format.
 * Universal ES module (browser + Node 18+). Only WebCrypto + CompressionStream.
 *
 * What changed versus SEP1 (sep-crypto.js):
 *   - No repeating-key XOR. Every suite uses a real cipher keyed from a real KDF.
 *   - Every file gets a fresh random salt and nonce prefix => unique keys/keystreams.
 *   - Everything is authenticated (header included). Tampering, truncation and
 *     chunk reordering are detected before any plaintext is returned.
 *   - Chunked (STREAM-style) so the format does not require one giant AEAD call.
 *
 * Suites (all selectable, all share the same container):
 *   1  ChaCha20-Poly1305   (RFC 8439; pure JS here, OpenSSL in C++)
 *   2  HMAC-SHA256 CTR + HMAC-SHA256 tag (encrypt-then-MAC, WebCrypto only)
 *   3  AES-256-GCM         (WebCrypto)
 *
 * Container (big-endian integers). The 36-byte header is the AAD of every chunk:
 *   0..3    "SEP2"
 *   4       format version = 1
 *   5       suite id
 *   6       flags: bit0 password used, bit1 key file used, bit2 gzip-compressed
 *   7       KDF id = 1 (PBKDF2-HMAC-SHA256)
 *   8..11   KDF iterations (u32)
 *   12..27  salt (16 random bytes)
 *   28..34  nonce prefix (7 random bytes)
 *   35      chunk size as log2 (16 => 64 KiB)
 *   36..    chunks: ciphertext || 16-byte tag. Every chunk but the last is
 *           (2^log2 + 16) bytes; the last one is whatever remains.
 *
 * Per-chunk 12-byte nonce = noncePrefix(7) || u32be(chunkIndex) || finalFlag(1).
 *
 * Key schedule:
 *   ikm    = u32be(len(pw)) || pw || u32be(len(keyfile)) || keyfile
 *   master = PBKDF2-HMAC-SHA256(ikm, salt, iterations, 32 bytes)
 *   encKey = HMAC-SHA256(master, "SEP2 enc" || suiteId || 0x01)   (HKDF-Expand, 1 block)
 *   macKey = HMAC-SHA256(master, "SEP2 mac" || suiteId || 0x01)   (suite 2 only)
 *
 * Plaintext = [extLen u8][ext utf8][file bytes], gzip-compressed when flag bit2 is set.
 */

export const SEP2_MAGIC = [0x53, 0x45, 0x50, 0x32];
export const SEP2_VERSION = 1;
export const HEADER_LEN = 36;
export const TAG_LEN = 16;
export const DEFAULT_ITERATIONS = 600000;
export const DEFAULT_CHUNK_LOG2 = 16;

export const SUITE = Object.freeze({
	CHACHA20_POLY1305: 1,
	HMAC_CTR: 2,
	AES_256_GCM: 3,
});

const FLAG_PASSWORD = 1;
const FLAG_KEYFILE = 2;
const FLAG_GZIP = 4;

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------------------------------------------------------------- helpers

export function randomBytes(n) {
	return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

function concat(...parts) {
	let len = 0;
	for (const p of parts) len += p.length;
	const out = new Uint8Array(len);
	let o = 0;
	for (const p of parts) { out.set(p, o); o += p.length; }
	return out;
}

function u32be(v) {
	return new Uint8Array([(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]);
}

function readU32be(b, o) {
	return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
}

function ctEqual(a, b) {
	if (a.length !== b.length) return false;
	let d = 0;
	for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
	return d === 0;
}

async function gzip(bytes) {
	const s = new Response(bytes).body.pipeThrough(new CompressionStream('gzip'));
	return new Uint8Array(await new Response(s).arrayBuffer());
}

async function gunzip(bytes) {
	const s = new Response(bytes).body.pipeThrough(new DecompressionStream('gzip'));
	return new Uint8Array(await new Response(s).arrayBuffer());
}

function chunkNonce(prefix, index, isFinal) {
	const n = new Uint8Array(12);
	n.set(prefix, 0);
	n.set(u32be(index), 7);
	n[11] = isFinal ? 1 : 0;
	return n;
}

// ---------------------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)

function rotl(v, n) { return (v << n) | (v >>> (32 - n)); }

function chachaBlock(keyWords, counter, nonceWords, out64) {
	const x = new Uint32Array(16);
	x[0] = 0x61707865; x[1] = 0x3320646e; x[2] = 0x79622d32; x[3] = 0x6b206574;
	for (let i = 0; i < 8; i++) x[4 + i] = keyWords[i];
	x[12] = counter >>> 0;
	x[13] = nonceWords[0]; x[14] = nonceWords[1]; x[15] = nonceWords[2];
	const s = Uint32Array.from(x);
	const qr = (a, b, c, d) => {
		s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 16) >>> 0;
		s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 12) >>> 0;
		s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 8) >>> 0;
		s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 7) >>> 0;
	};
	for (let i = 0; i < 10; i++) {
		qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
		qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
	}
	for (let i = 0; i < 16; i++) {
		const v = (s[i] + x[i]) >>> 0;
		out64[i * 4] = v & 255; out64[i * 4 + 1] = (v >>> 8) & 255;
		out64[i * 4 + 2] = (v >>> 16) & 255; out64[i * 4 + 3] = (v >>> 24) & 255;
	}
}

function leWords(bytes) {
	const w = new Uint32Array(bytes.length / 4);
	for (let i = 0; i < w.length; i++) {
		w[i] = (bytes[i * 4] | (bytes[i * 4 + 1] << 8) | (bytes[i * 4 + 2] << 16) | (bytes[i * 4 + 3] << 24)) >>> 0;
	}
	return w;
}

function chachaXor(key, nonce, counter, data) {
	const kw = leWords(key);
	const nw = leWords(nonce);
	const out = new Uint8Array(data.length);
	const block = new Uint8Array(64);
	for (let off = 0, c = counter; off < data.length; off += 64, c++) {
		chachaBlock(kw, c, nw, block);
		const n = Math.min(64, data.length - off);
		for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ block[i];
	}
	return out;
}

function leToBig(bytes) {
	let v = 0n;
	for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
	return v;
}

function poly1305(key32, msg) {
	const P = (1n << 130n) - 5n;
	const r = leToBig(key32.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
	const s = leToBig(key32.subarray(16, 32));
	let acc = 0n;
	for (let off = 0; off < msg.length; off += 16) {
		const blk = msg.subarray(off, Math.min(off + 16, msg.length));
		const n = leToBig(blk) | (1n << BigInt(8 * blk.length));
		acc = ((acc + n) * r) % P;
	}
	let t = (acc + s) & ((1n << 128n) - 1n);
	const tag = new Uint8Array(16);
	for (let i = 0; i < 16; i++) { tag[i] = Number(t & 255n); t >>= 8n; }
	return tag;
}

function pad16(len) { return new Uint8Array((16 - (len % 16)) % 16); }

function le64(v) {
	const b = new Uint8Array(8);
	let x = BigInt(v);
	for (let i = 0; i < 8; i++) { b[i] = Number(x & 255n); x >>= 8n; }
	return b;
}

function chachaPolyTag(key, nonce, aad, ct) {
	const polyKey = new Uint8Array(64);
	chachaBlock(leWords(key), 0, leWords(nonce), polyKey);
	const mac = concat(aad, pad16(aad.length), ct, pad16(ct.length), le64(aad.length), le64(ct.length));
	return poly1305(polyKey.subarray(0, 32), mac);
}

export function chacha20poly1305Seal(key, nonce, aad, plaintext) {
	const ct = chachaXor(key, nonce, 1, plaintext);
	return concat(ct, chachaPolyTag(key, nonce, aad, ct));
}

export function chacha20poly1305Open(key, nonce, aad, sealed) {
	if (sealed.length < TAG_LEN) return null;
	const ct = sealed.subarray(0, sealed.length - TAG_LEN);
	const tag = sealed.subarray(sealed.length - TAG_LEN);
	if (!ctEqual(tag, chachaPolyTag(key, nonce, aad, ct))) return null;
	return chachaXor(key, nonce, 1, ct);
}

// ---------------------------------------------------------------- HMAC-CTR (suite 2)

async function hmacKey(raw) {
	return subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}

async function hmac(key, data) {
	return new Uint8Array(await subtle.sign('HMAC', key, data));
}

async function hmacCtrKeystreamXor(encKey, nonce, data) {
	const blocks = Math.ceil(data.length / 32);
	const out = new Uint8Array(data.length);
	const BATCH = 256;
	for (let start = 0; start < blocks; start += BATCH) {
		const end = Math.min(blocks, start + BATCH);
		const ks = await Promise.all(
			Array.from({ length: end - start }, (_, k) => hmac(encKey, concat(nonce, u32be(start + k))))
		);
		for (let b = start; b < end; b++) {
			const stream = ks[b - start];
			const o = b * 32;
			const n = Math.min(32, data.length - o);
			for (let i = 0; i < n; i++) out[o + i] = data[o + i] ^ stream[i];
		}
	}
	return out;
}

async function hmacCtrTag(macKey, aad, nonce, ct) {
	const full = await hmac(macKey, concat(u32be(aad.length), aad, nonce, ct));
	return full.subarray(0, TAG_LEN);
}

// ---------------------------------------------------------------- key schedule

async function deriveKeys(password, keyBytes, salt, iterations, suite) {
	const pw = password ? enc.encode(password) : new Uint8Array(0);
	const kf = keyBytes || new Uint8Array(0);
	const ikm = concat(u32be(pw.length), pw, u32be(kf.length), kf);
	const base = await subtle.importKey('raw', ikm, 'PBKDF2', false, ['deriveBits']);
	const master = new Uint8Array(await subtle.deriveBits(
		{ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, 256));
	const mk = await hmacKey(master);
	const expand = (label) => hmac(mk, concat(enc.encode(label), new Uint8Array([suite, 1])));
	const encKey = await expand('SEP2 enc');
	const macKey = suite === SUITE.HMAC_CTR ? await expand('SEP2 mac') : null;
	return { encKey, macKey };
}

// ---------------------------------------------------------------- chunk seal/open

async function makeSuite(suite, keys) {
	if (suite === SUITE.CHACHA20_POLY1305) {
		return {
			seal: async (nonce, aad, pt) => chacha20poly1305Seal(keys.encKey, nonce, aad, pt),
			open: async (nonce, aad, sealed) => chacha20poly1305Open(keys.encKey, nonce, aad, sealed),
		};
	}
	if (suite === SUITE.AES_256_GCM) {
		const k = await subtle.importKey('raw', keys.encKey, 'AES-GCM', false, ['encrypt', 'decrypt']);
		return {
			seal: async (nonce, aad, pt) => new Uint8Array(await subtle.encrypt(
				{ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, k, pt)),
			open: async (nonce, aad, sealed) => {
				try {
					return new Uint8Array(await subtle.decrypt(
						{ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, k, sealed));
				} catch { return null; }
			},
		};
	}
	if (suite === SUITE.HMAC_CTR) {
		const ek = await hmacKey(keys.encKey);
		const mk = await hmacKey(keys.macKey);
		return {
			seal: async (nonce, aad, pt) => {
				const ct = await hmacCtrKeystreamXor(ek, nonce, pt);
				return concat(ct, await hmacCtrTag(mk, aad, nonce, ct));
			},
			open: async (nonce, aad, sealed) => {
				if (sealed.length < TAG_LEN) return null;
				const ct = sealed.subarray(0, sealed.length - TAG_LEN);
				const tag = sealed.subarray(sealed.length - TAG_LEN);
				if (!ctEqual(tag, await hmacCtrTag(mk, aad, nonce, ct))) return null;
				return hmacCtrKeystreamXor(ek, nonce, ct);
			},
		};
	}
	throw new Error('Unknown SEP2 suite.');
}

// ---------------------------------------------------------------- public API

export function isSEP2(bytes) {
	return bytes.length >= HEADER_LEN + TAG_LEN &&
		bytes[0] === SEP2_MAGIC[0] && bytes[1] === SEP2_MAGIC[1] &&
		bytes[2] === SEP2_MAGIC[2] && bytes[3] === SEP2_MAGIC[3];
}

/**
 * creds: { password?: string, keyBytes?: Uint8Array } (at least one)
 * opts:  { suite, iterations, chunkLog2, compress, _salt, _noncePrefix }  (_ = test hooks)
 */
export async function encryptSEP2(dataBytes, ext, creds, opts = {}) {
	const suite = opts.suite ?? SUITE.CHACHA20_POLY1305;
	const iterations = opts.iterations ?? DEFAULT_ITERATIONS;
	const chunkLog2 = opts.chunkLog2 ?? DEFAULT_CHUNK_LOG2;
	const compress = opts.compress ?? true;
	const hasPw = !!(creds && creds.password);
	const hasKf = !!(creds && creds.keyBytes && creds.keyBytes.length);
	if (!hasPw && !hasKf) throw new Error('A password or key file is required.');
	if (![1, 2, 3].includes(suite)) throw new Error('Unknown SEP2 suite.');
	if (chunkLog2 < 10 || chunkLog2 > 24) throw new Error('Bad chunk size.');
	const extBytes = enc.encode(ext || '');
	if (extBytes.length > 255) throw new Error('Extension too long.');

	let payload = concat(new Uint8Array([extBytes.length]), extBytes, dataBytes);
	if (compress) payload = await gzip(payload);

	const salt = opts._salt ?? randomBytes(16);
	const noncePrefix = opts._noncePrefix ?? randomBytes(7);
	const flags = (hasPw ? FLAG_PASSWORD : 0) | (hasKf ? FLAG_KEYFILE : 0) | (compress ? FLAG_GZIP : 0);

	const header = new Uint8Array(HEADER_LEN);
	header.set(SEP2_MAGIC, 0);
	header[4] = SEP2_VERSION; header[5] = suite; header[6] = flags; header[7] = 1;
	header.set(u32be(iterations), 8);
	header.set(salt, 12);
	header.set(noncePrefix, 28);
	header[35] = chunkLog2;

	const keys = await deriveKeys(creds.password, creds.keyBytes, salt, iterations, suite);
	const cs = await makeSuite(suite, keys);
	const chunkSize = 1 << chunkLog2;
	const count = Math.max(1, Math.ceil(payload.length / chunkSize));
	const parts = [header];
	for (let i = 0; i < count; i++) {
		const pt = payload.subarray(i * chunkSize, Math.min(payload.length, (i + 1) * chunkSize));
		parts.push(await cs.seal(chunkNonce(noncePrefix, i, i === count - 1), header, pt));
	}
	return concat(...parts);
}

export async function decryptSEP2(encBytes, creds) {
	if (!isSEP2(encBytes)) throw new Error('Not a SEP2 file.');
	const header = encBytes.subarray(0, HEADER_LEN);
	if (header[4] !== SEP2_VERSION) throw new Error('Unsupported SEP2 version.');
	const suite = header[5];
	const flags = header[6];
	if (![1, 2, 3].includes(suite) || header[7] !== 1) throw new Error('Unsupported SEP2 parameters.');
	const iterations = readU32be(header, 8);
	if (iterations < 1 || iterations > 100000000) throw new Error('Unsupported SEP2 parameters.');
	const chunkLog2 = header[35];
	if (chunkLog2 < 10 || chunkLog2 > 24) throw new Error('Unsupported SEP2 parameters.');
	const needPw = (flags & FLAG_PASSWORD) !== 0;
	const needKf = (flags & FLAG_KEYFILE) !== 0;
	if (needPw && !(creds && creds.password)) throw new Error('This file needs a password.');
	if (needKf && !(creds && creds.keyBytes && creds.keyBytes.length)) throw new Error('This file needs a key file.');

	const salt = header.slice(12, 28);
	const noncePrefix = header.slice(28, 35);
	const keys = await deriveKeys(needPw ? creds.password : '', needKf ? creds.keyBytes : null, salt, iterations, suite);
	const cs = await makeSuite(suite, keys);
	const fail = () => new Error('Decryption failed! Wrong password or key file, or the file is corrupted.');

	const chunkSize = 1 << chunkLog2;
	const body = encBytes.subarray(HEADER_LEN);
	const parts = [];
	let pos = 0;
	for (let i = 0; ; i++) {
		if (i > 0xFFFFFFFF) throw fail();
		const remaining = body.length - pos;
		const isFinal = remaining <= chunkSize + TAG_LEN;
		const len = isFinal ? remaining : chunkSize + TAG_LEN;
		if (len < TAG_LEN) throw fail();
		const pt = await cs.open(chunkNonce(noncePrefix, i, isFinal), header, body.subarray(pos, pos + len));
		if (!pt) throw fail();
		parts.push(pt);
		pos += len;
		if (isFinal) break;
	}
	let payload = concat(...parts);
	if (flags & FLAG_GZIP) payload = await gunzip(payload);
	if (payload.length < 1 || payload.length < 1 + payload[0]) throw fail();
	const extLen = payload[0];
	return {
		data: payload.slice(1 + extLen),
		ext: dec.decode(payload.subarray(1, 1 + extLen)),
		suite,
	};
}
