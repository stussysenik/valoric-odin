package net_tls

// TLS 1.3 cryptographic core (RFC 8446 §5, §7): the key schedule and the AEAD
// record layer. This is pure logic — no sockets, no handshake messages — so it
// can be unit-tested against the RFC's published vectors before the stateful
// handshake is layered on top.
//
// Built entirely on core:crypto primitives (HKDF, AES-GCM, ChaCha20-Poly1305,
// SHA-2). This is "compose tested primitives into a TLS state machine", not
// "implement crypto from scratch".

import "core:crypto/aes"
import "core:crypto/chacha20poly1305"
import "core:crypto/hash"
import "core:crypto/hkdf"
import "core:crypto/sha2"
import "core:strings"

// A TLS 1.3 cipher suite. Only the three RFC 8446 §B.4 suites; the first is
// mandatory-to-implement and is what api.openai.com (and every TLS 1.3 server)
// is required to support.
Cipher :: enum {
	AES_128_GCM_SHA256,
	AES_256_GCM_SHA384,
	CHACHA20_POLY1305_SHA256,
}

Cipher_Info :: struct {
	key_len  : int,
	iv_len   : int,
	tag_len  : int,
	hash_alg : hash.Algorithm,
}

// cipher_info returns the static parameters for a cipher suite.
cipher_info :: proc(c: Cipher) -> Cipher_Info {
	switch c {
	case .AES_128_GCM_SHA256:
		return Cipher_Info{key_len = 16, iv_len = 12, tag_len = 16, hash_alg = .SHA256}
	case .AES_256_GCM_SHA384:
		return Cipher_Info{key_len = 32, iv_len = 12, tag_len = 16, hash_alg = .SHA384}
	case .CHACHA20_POLY1305_SHA256:
		return Cipher_Info{key_len = 32, iv_len = 12, tag_len = 16, hash_alg = .SHA256}
	}
	return Cipher_Info{}
}

// hash_len is the digest length for a cipher suite's hash.
hash_len :: proc(c: Cipher) -> int {
	return hash.DIGEST_SIZES[cipher_info(c).hash_alg]
}

// ---- Key schedule (RFC 8446 §7.1) -------------------------------------

// hkdf_expand_label implements HKDF-Expand-Label per RFC 8446 §7.1:
//   HKDF-Expand-Label(Secret, Label, Context, Length) =
//     HKDF-Expand(Secret, HkdfLabel, Length)
// where HkdfLabel = { u16 length; u8 l; "tls13 "+Label; u8 c; Context }.
hkdf_expand_label :: proc(secret: []byte, label: string, ctx_bytes: []byte, length: int, c: Cipher) -> []byte {
	info: [dynamic]byte

	// u16 length (big-endian).
	append(&info, u8((length >> 8) & 0xff))
	append(&info, u8(length & 0xff))

	// label = "tls13 " + Label
	prefix := "tls13 "
	lbl_len := len(prefix) + len(label)
	append(&info, u8(lbl_len))
	for i in 0..<len(prefix) {
		append(&info, prefix[i])
	}
	for i in 0..<len(label) {
		append(&info, label[i])
	}

	// ctx_bytes
	append(&info, u8(len(ctx_bytes)))
	for i in 0..<len(ctx_bytes) {
		append(&info, ctx_bytes[i])
	}

	dst := make([]byte, length)
	hkdf.expand(cipher_info(c).hash_alg, secret, info[:], dst)
	delete(info)
	return dst
}

// derive_secret implements Derive-Secret per RFC 8446 §7.1:
//   Derive-Secret(Secret, Label, Messages) =
//     HKDF-Expand-Label(Secret, Label, Hash(Messages), Hash.length)
derive_secret :: proc(secret: []byte, label: string, messages: []byte, c: Cipher) -> []byte {
	alg := cipher_info(c).hash_alg
	h := hash.hash_bytes(alg, messages)
	defer delete(h)
	return hkdf_expand_label(secret, label, h, hash_len(c), c)
}

// derive_traffic_keys derives the AEAD key and IV for one traffic secret
// (RFC 8446 §7.1: key = Expand-Label(Secret,"key","",key_len);
// iv = Expand-Label(Secret,"iv","",iv_len)).
derive_traffic_keys :: proc(traffic_secret: []byte, c: Cipher) -> (key, iv: []byte) {
	info := cipher_info(c)
	key = hkdf_expand_label(traffic_secret, "key", nil, info.key_len, c)
	iv = hkdf_expand_label(traffic_secret, "iv", nil, info.iv_len, c)
	return
}

// ---- Transcript hash (RFC 8446 §4.4.1) -------------------------------

// Transcript_Hash wraps an incremental SHA context. The handshake transcript
// is the concatenation of all handshake messages in order; its hash feeds the
// key schedule (Derive-Secret) and the Finished MAC.
Transcript_Hash :: struct {
	inner : sha2.Context_256,
}

// th_init starts a transcript hash (SHA-256; the mandatory suite's hash).
th_init :: proc(th: ^Transcript_Hash) {
	sha2.init_256(&th.inner)
}

// th_update adds a handshake message to the transcript.
th_update :: proc(th: ^Transcript_Hash, data: []byte) {
	sha2.update(&th.inner, data)
}

// th_sum returns the current transcript hash WITHOUT consuming the context.
// The transcript is a rolling hash: it is sampled repeatedly (for traffic-key
// derivation, CertificateVerify, Finished) while still being extended. We must
// therefore finalize a CLONE — sha2.final otherwise resets the context, which
// would wipe every byte accepted so far and corrupt all later samples.
th_sum :: proc(th: ^Transcript_Hash) -> []byte {
	h := make([]byte, hash.DIGEST_SIZES[.SHA256])
	sha2.final(&th.inner, h, true)
	return h
}

// ---- Record layer (RFC 8446 §5) --------------------------------------

// xor_nonce builds the per-record AEAD nonce: the 64-bit sequence number,
// zero-padded to iv_len and XORed with the static traffic IV (RFC 8446 §5.3).
xor_nonce :: proc(iv: []byte, seq: u64) -> []byte {
	nonce := make([]byte, len(iv))
	copy(nonce, iv)
	for i in 0..<8 {
		idx := len(iv) - 1 - i
		nonce[idx] = nonce[idx] ~ u8(seq >> u32(i * 8))
	}
	return nonce
}

// aead_seal encrypts `input` with the suite's AEAD, writing ciphertext and tag.
aead_seal :: proc(c: Cipher, key, iv, aad, input, ciphertext, tag: []byte) {
	switch c {
	case .AES_128_GCM_SHA256, .AES_256_GCM_SHA384: {
		ctx: aes.Context_GCM
		aes.init_gcm(&ctx, key)
		aes.seal_gcm(&ctx, ciphertext, tag, iv, aad, input)
	}
	case .CHACHA20_POLY1305_SHA256: {
		ctx: chacha20poly1305.Context
		chacha20poly1305.init(&ctx, key)
		chacha20poly1305.seal(&ctx, ciphertext, tag, iv, aad, input)
	}
	}
}

// aead_open verifies and decrypts `ciphertext`+`tag`. Returns false on auth fail.
aead_open :: proc(c: Cipher, key, iv, aad, ciphertext, tag, plaintext: []byte) -> bool {
	switch c {
	case .AES_128_GCM_SHA256, .AES_256_GCM_SHA384: {
		ctx: aes.Context_GCM
		aes.init_gcm(&ctx, key)
		return aes.open_gcm(&ctx, plaintext, iv, aad, ciphertext, tag)
	}
	case .CHACHA20_POLY1305_SHA256: {
		ctx: chacha20poly1305.Context
		chacha20poly1305.init(&ctx, key)
		return chacha20poly1305.open(&ctx, plaintext, iv, aad, ciphertext, tag)
	}
	}
	return false
}

// record_seal encrypts one TLS 1.3 record. The outer content type is always
// application_data (23); the real content type is appended as the inner type
// byte before encryption. Returns the full record (5-byte header + ciphertext
// + tag).
record_seal :: proc(key, iv: []byte, seq: u64, plaintext: []byte, content_type: u8, c: Cipher) -> []byte {
	info := cipher_info(c)
	nonce := xor_nonce(iv, seq)
	defer delete(nonce)

	// Plaintext input = content + inner content type.
	input := make([]byte, len(plaintext) + 1)
	copy(input, plaintext)
	input[len(plaintext)] = content_type

	ciphertext := make([]byte, len(input))
	tag := make([]byte, info.tag_len)

	// Header first — it doubles as the AEAD AAD (RFC 8446 §5.2).
	length := len(ciphertext) + info.tag_len
	hdr: [5]byte
	hdr[0] = 23
	hdr[1] = 0x03
	hdr[2] = 0x03
	hdr[3] = u8((length >> 8) & 0xff)
	hdr[4] = u8(length & 0xff)

	aead_seal(c, key, nonce, hdr[:], input, ciphertext, tag)

	record := make([]byte, 5 + length)
	copy(record[0:5], hdr[:])
	copy(record[5:], ciphertext)
	copy(record[5 + len(ciphertext):], tag)
	delete(input)
	delete(ciphertext)
	delete(tag)
	return record
}

// record_open decrypts one TLS 1.3 record. `record` is the full record
// (header + ciphertext + tag). Returns the inner content type and plaintext.
// Returns ok=false on any AEAD verification failure.
record_open :: proc(key, iv: []byte, seq: u64, record: []byte, c: Cipher) -> (content_type: u8, plaintext: []byte, ok: bool) {
	info := cipher_info(c)
	if len(record) < 5 + info.tag_len {
		return
	}

	aad := record[:5]
	body := record[5:]
	ciphertext_len := len(body) - info.tag_len
	ciphertext := body[:ciphertext_len]
	tag := body[ciphertext_len:]

	nonce := xor_nonce(iv, seq)
	defer delete(nonce)

	input := make([]byte, ciphertext_len)
	if !aead_open(c, key, nonce, aad, ciphertext, tag, input) {
		delete(input)
		return
	}

	// Last byte is the inner content type; the rest is the plaintext.
	content_type = input[len(input) - 1]
	plaintext = make([]byte, len(input) - 1)
	copy(plaintext, input[:len(input) - 1])
	delete(input)
	return content_type, plaintext, true
}
