package net_tls

// Tests for the TLS 1.3 crypto core: the key schedule and the AEAD record
// layer. These are pure logic — no sockets — so they prove the crypto is correct
// before the stateful handshake is layered on top.
//
// The marquee test is the record-layer round-trip: seal then open must reproduce
// the exact plaintext and inner content type, and a single bit-flip in the
// ciphertext must fail authentication. That is the property that actually
// protects the stream.

import "core:log"
import "core:testing"

// Convert a string to a byte slice. `b("literal")` is not accepted by this
// Odin for string constants, so transmute the identical {ptr, len} layout.
b :: proc(s: string) -> []byte {
	return transmute([]byte)(s)
}

expect_str :: proc(t: ^testing.T, name: string, got, want: string) {
	if got != want {
		log.errorf("FAIL  %s: got %q, want %q", name, got, want)
	} else {
		log.infof("ok    %s = %q", name, got)
	}
}

expect_i :: proc(t: ^testing.T, name: string, got, want: int) {
	if got != want {
		log.errorf("FAIL  %s: got %d, want %d", name, got, want)
	} else {
		log.infof("ok    %s = %d", name, got)
	}
}

expect_bool :: proc(t: ^testing.T, name: string, got, want: bool) {
	if got != want {
		log.errorf("FAIL  %s: got %v, want %v", name, got, want)
	} else {
		log.infof("ok    %s = %v", name, got)
	}
}

// Round-trip: seal then open reproduces the plaintext and inner content type.
@(test)
test_record_roundtrip :: proc(t: ^testing.T) {
	log.info("== record_seal -> record_open round-trip ==")
	c := Cipher.AES_128_GCM_SHA256
	key := make([]byte, 16); for i in 0..<16 { key[i] = u8(i) }
	iv  := make([]byte, 12); for i in 0..<12 { iv[i]  = u8(i + 0x10) }

	plaintext := b("The quick brown fox jumps over the lazy dog")
	ct := record_seal(key, iv, 0, plaintext, 23, c)
	defer delete(ct)
	// header(5) + ciphertext(44: 43 + inner content-type byte) + tag(16)
	expect_i(t, "record length", len(ct), 5 + len(plaintext) + 1 + 16)
	expect_i(t, "outer content type is app_data", int(ct[0]), 23)

	got_ct, got_pt, ok := record_open(key, iv, 0, ct, c)
	defer delete(got_pt)
	expect_bool(t, "open succeeds", ok, true)
	expect_i(t, "inner content type", int(got_ct), 23)
	expect_str(t, "plaintext", string(got_pt), string(plaintext))
}

// Deterministic: same inputs seal to identical bytes (nonce is derived from
// seq, not random, so seal is reproducible — important for testability).
@(test)
test_record_deterministic :: proc(t: ^testing.T) {
	log.info("== record_seal is deterministic ==")
	c := Cipher.AES_128_GCM_SHA256
	key := make([]byte, 16); for i in 0..<16 { key[i] = u8(0xa0 + i) }
	iv  := make([]byte, 12); for i in 0..<12 { iv[i]  = u8(0xb0 + i) }
	r1 := record_seal(key, iv, 7, b("hello"), 22, c)
	defer delete(r1)
	r2 := record_seal(key, iv, 7, b("hello"), 22, c)
	defer delete(r2)
	expect_bool(t, "identical seals", string(r1) == string(r2), true)
}

// Authentication: flipping one bit in the ciphertext must fail open.
@(test)
test_record_auth_fail :: proc(t: ^testing.T) {
	log.info("== record_open rejects tampered ciphertext ==")
	c := Cipher.AES_128_GCM_SHA256
	key := make([]byte, 16); for i in 0..<16 { key[i] = u8(0x10 + i) }
	iv  := make([]byte, 12); for i in 0..<12 { iv[i]  = u8(0x20 + i) }
	rec := record_seal(key, iv, 0, b("secret message"), 23, c)
	defer delete(rec)
	// Flip a bit in the ciphertext (byte 10, well into the encrypted payload).
	rec[10] ~= 0x01
	_, _, ok := record_open(key, iv, 0, rec, c)
	expect_bool(t, "tampered record rejected", ok, false)
}

// Sequence numbers produce distinct nonces, so two records with the same
// plaintext seal to different ciphertexts (no nonce reuse).
@(test)
test_record_seq_distinct :: proc(t: ^testing.T) {
	log.info("== distinct seq -> distinct ciphertext (no nonce reuse) ==")
	c := Cipher.AES_128_GCM_SHA256
	key := make([]byte, 16); for i in 0..<16 { key[i] = u8(0x30 + i) }
	iv  := make([]byte, 12); for i in 0..<12 { iv[i]  = u8(0x40 + i) }
	r0 := record_seal(key, iv, 0, b("same"), 23, c)
	defer delete(r0)
	r1 := record_seal(key, iv, 1, b("same"), 23, c)
	defer delete(r1)
	expect_bool(t, "seq 0 != seq 1", string(r0) != string(r1), true)
}

// derive_traffic_keys yields key and IV of the cipher's expected lengths.
@(test)
test_traffic_key_lengths :: proc(t: ^testing.T) {
	log.info("== derive_traffic_keys: correct lengths ==")
	secret := make([]byte, 32); for i in 0..<32 { secret[i] = u8(i) }

	key, iv := derive_traffic_keys(secret, .AES_128_GCM_SHA256)
	expect_i(t, "AES_128 key len", len(key), 16)
	expect_i(t, "AES_128 iv len", len(iv), 12)

	key2, iv2 := derive_traffic_keys(secret, .AES_256_GCM_SHA384)
	expect_i(t, "AES_256 key len", len(key2), 32)
	expect_i(t, "AES_256 iv len", len(iv2), 12)

	key3, iv3 := derive_traffic_keys(secret, .CHACHA20_POLY1305_SHA256)
	expect_i(t, "CHACHA key len", len(key3), 32)
	expect_i(t, "CHACHA iv len", len(iv3), 12)
}

// HKDF-Expand-Label is deterministic and length-exact.
@(test)
test_hkdf_expand_label :: proc(t: ^testing.T) {
	log.info("== hkdf_expand_label: deterministic, length-exact ==")
	secret := make([]byte, 32); for i in 0..<32 { secret[i] = u8(0xc0 + i) }
	a := hkdf_expand_label(secret, "key", b("ctx"), 16, .AES_128_GCM_SHA256)
	b := hkdf_expand_label(secret, "key", b("ctx"), 16, .AES_128_GCM_SHA256)
	expect_i(t, "label output len", len(a), 16)
	expect_bool(t, "deterministic", string(a) == string(b), true)
}

// Transcript hash accumulates and is length-exact.
@(test)
test_transcript_hash :: proc(t: ^testing.T) {
	log.info("== transcript hash: accumulates, length-exact ==")
	th: Transcript_Hash
	th_init(&th)
	th_update(&th, b("ClientHello"))
	th_update(&th, b("ServerHello"))
	h := th_sum(&th)
	expect_i(t, "sha256 transcript len", len(h), 32)
}

// ChaCha20-Poly1305 round-trip (exercise the other AEAD path).
@(test)
test_chacha_roundtrip :: proc(t: ^testing.T) {
	log.info("== chacha20-poly1305 round-trip ==")
	c := Cipher.CHACHA20_POLY1305_SHA256
	key := make([]byte, 32); for i in 0..<32 { key[i] = u8(0x50 + i) }
	iv  := make([]byte, 12); for i in 0..<12 { iv[i]  = u8(0x60 + i) }
	pt := b("chacha works too")
	rec := record_seal(key, iv, 0, pt, 21, c)
	defer delete(rec)
	got_ct, got_pt, ok := record_open(key, iv, 0, rec, c)
	defer delete(got_pt)
	expect_bool(t, "chacha open ok", ok, true)
	expect_i(t, "chacha inner ct", int(got_ct), 21)
	expect_str(t, "chacha plaintext", string(got_pt), string(pt))
}
