package net_tls

// Tests for the TLS 1.3 client handshake. The marquee test drives a full
// handshake against a *scripted* TLS 1.3 server — a peer implemented here with
// the same crypto.odin primitives, reached through the Record_Link seam. This
// proves the client's ClientHello encoding, key schedule, certificate
// verification, CertificateVerify and Finished MAC checks all line up with a
// real server's behavior, without needing a live network peer.
//
// The scripted server is not a general TLS server; it is the minimal peer that
// speaks exactly the flight a TLS 1.3 server sends in the happy path. That is
// precisely the behavior the client must interoperate with.

import "core:crypto"
import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:crypto/hash"
import "core:crypto/x25519"
import "core:crypto/x509"
import "core:log"
import "core:strings"
import "core:testing"
import "core:time"

// ---- Self-signed test certificate ------------------------------------

// make_self_signed_ed25519 generates a minimal self-signed Ed25519 certificate
// with the given Common Name, valid for roughly the next 365 days. Returns the
// DER-encoded certificate and the private key (for the scripted server to sign
// CertificateVerify). The cert is its own trust anchor.
make_self_signed_ed25519 :: proc(cn: string) -> (cert_der: []byte, priv: ed25519.Private_Key, ok: bool) {
	// Key pair.
	pk: ed25519.Private_Key
	if !ed25519.private_key_generate(&pk) { return }
	defer ed25519.private_key_clear(&pk)
	pub_bytes := make([]byte, 32)
	ed25519.private_key_public_bytes(&pk, pub_bytes)
	defer delete(pub_bytes)

	// Build the SPKI public key.
	spki_key := x509.Public_Key{
		algorithm = .Ed25519,
		ec_point  = pub_bytes,
	}

	// Validity window.
	now := time.now()
	not_before := time.unix(time.time_to_unix(now) - 60, 0)
	not_after  := time.unix(time.time_to_unix(now) + 365 * 24 * 3600, 0)

	serial := []byte{0x01}
	subject := []x509.DN_Attribute{{.Common_Name, cn, nil}}

	tbs := x509.TBS_Certificate{
		serial              = serial,
		signature_algorithm = .Ed25519,
		issuer              = subject,
		not_before          = not_before,
		not_after           = not_after,
		subject             = subject,
		public_key          = spki_key,
		extensions          = nil,
	}

	tbs_der, merr := x509.marshal_tbs_certificate(tbs)
	if merr != .None { return }
	defer delete(tbs_der)

	// Self-sign: Ed25519 signs the TBS bytes directly.
	sig := make([]byte, 64)
	ed25519.sign(&pk, tbs_der, sig)
	defer delete(sig)

	cert, cerr := x509.marshal_certificate(tbs_der, .Ed25519, sig)
	if cerr != .None { return }

	// Keep a copy of the private key for the caller.
	priv = pk
	cert_der = cert
	ok = true
	return
}

// ---- Scripted TLS 1.3 server peer -----------------------------------

// A minimal TLS 1.3 server, for tests only. It reads the client's flight and
// writes the server's happy-path flight, driving the same key schedule the
// client does. State is held in Scripted_Server; the Record_Link procs close
// over it.
Scripted_Server :: struct {
	// Records written by the client (ClientHello, then client Finished).
	in_records : [dynamic][]byte,
	// Records to deliver to the client (ServerHello, then the encrypted flight).
	out_records : [dynamic][]byte,
	out_idx     : int,

	cipher      : Cipher,
	cert_der    : []byte,
	priv        : ed25519.Private_Key,

	// x25519 server keypair.
	srv_priv    : [32]byte,
	srv_pub     : [32]byte,

	// Transcript + secrets (mirror of the client's view).
	th          : Transcript_Hash,
	shared      : []byte,
	handshake_secret : []byte,
	server_hs_secret : []byte,
	client_hs_secret : []byte,
	app_server_secret : []byte,
	app_client_secret : []byte,
	server_seq  : u64,
	client_seq  : u64,
}

ss_destroy :: proc(ss: ^Scripted_Server) {
	for r in ss.in_records { delete(r) }
	delete(ss.in_records)
	for r in ss.out_records { if r != nil { delete(r) } }
	delete(ss.out_records)
	if ss.shared != nil { delete(ss.shared) }
	if ss.handshake_secret != nil { delete(ss.handshake_secret) }
	if ss.server_hs_secret != nil { delete(ss.server_hs_secret) }
	if ss.client_hs_secret != nil { delete(ss.client_hs_secret) }
	if ss.app_server_secret != nil { delete(ss.app_server_secret) }
	if ss.app_client_secret != nil { delete(ss.app_client_secret) }
	ed25519.private_key_clear(&ss.priv)
}

// ss_read is the link.read proc: returns the next scripted out-record. The
// caller takes OWNERSHIP (the real client deletes what it reads), so we
// transfer the slot and advance; ss_destroy must skip the nil'd slots.
ss_read :: proc(data: rawptr) -> (record: []byte, ok: bool) {
	ss := (^Scripted_Server)(data)
	if ss.out_idx >= len(ss.out_records) { return }
	record = ss.out_records[ss.out_idx]
	ss.out_records[ss.out_idx] = nil
	ss.out_idx += 1
	return record, true
}

// ss_write is the link.write proc: the client retains ownership of `record`
// (it deletes after writing, just like a socket send), so we must COPY it if
// we want to retain a reference. The first write is ClientHello; once seen,
// we generate the server's entire flight. The second is the client Finished.
ss_write :: proc(data: rawptr, record: []byte) -> bool {
	ss := (^Scripted_Server)(data)
	cp := make([]byte, len(record))
	copy(cp, record)
	append(&ss.in_records, cp)

	// React to ClientHello: build the server's entire flight.
	if len(ss.in_records) == 1 {
		_build_server_flight(ss)
	}
	return true
}

// _parse_client_hello extracts the client's x25519 public key from a
// ClientHello body (we only need key_share for the happy path).
_parse_client_hello :: proc(body: []byte) -> (pub: []byte, ok: bool) {
	d := Decoder{data = body}
	// legacy_version(2) random(32).
	_, vok := d_bytes(&d, 34); if !vok { return }
	// session_id (opaque<8>).
	_, sok := d_opaque8(&d); if !sok { return }
	// cipher_suites (opaque<16>).
	_, cok := d_opaque16(&d); if !cok { return }
	// compression (2 bytes: 1, 0).
	_, cmok := d_bytes(&d, 2); if !cmok { return }
	// extensions (opaque<16>).
	ext, eok := d_opaque16(&d); if !eok { return }
	ed := Decoder{data = ext}
	for ed.pos < len(ed.data) {
		et, etok := d_u16(&ed); if !etok { return }
		eb, eebok := d_opaque16(&ed); if !eebok { return }
		if et == EXT_KEY_SHARE {
			kd := Decoder{data = eb}
			grp, gok := d_u16(&kd); if !gok || grp != GROUP_X25519 { return }
			klen, klok := d_u16(&kd); if !klok || int(klen) != 32 { return }
			pub, spok := d_bytes(&kd, 32)
			return
		}
	}
	return
}

// _build_server_flight constructs ServerHello + the encrypted server flight
// and appends them (as raw records) to ss.out_records.
_build_server_flight :: proc(ss: ^Scripted_Server) {
	client_hello := ss.in_records[0]
	// Strip the 5-byte record header to get the handshake body.
	ch_body := client_hello[5:]

	client_pub, cok := _parse_client_hello(ch_body)
	if !cok { return }
	defer delete(client_pub)

	// Server x25519 keypair + shared secret.
	crypto.rand_bytes(ss.srv_priv[:])
	x25519.scalarmult_basepoint(ss.srv_pub[:], ss.srv_priv[:])
	ss.shared = make([]byte, 32)
	x25519.scalarmult(ss.shared, ss.srv_priv[:], client_pub)

	// Build ServerHello body.
	sh := _build_server_hello(ss)
	defer delete(sh)

	// Transcript: CH || SH.
	th_init(&ss.th)
	th_update(&ss.th, ch_body)
	th_update(&ss.th, sh)

	// Derive handshake traffic secrets (same schedule as the client).
	_derive_secrets(ss)

	// Send ServerHello as a plaintext record.
	append(&ss.out_records, wrap_record(sh, CONTENT_HANDSHAKE))

	// Build the encrypted flight as one coalesced record carrying
	// EncryptedExtensions + Certificate + CertificateVerify + Finished.
	flight := _build_encrypted_flight(ss)
	defer delete(flight)
	append(&ss.out_records, flight)
}

_build_server_hello :: proc(ss: ^Scripted_Server) -> []byte {
	c := Cipher.AES_128_GCM_SHA256
	ss.cipher = c
	b: strings.Builder
	encode_u16(&b, VERSION_TLS13)
	rand: [32]byte
	crypto.rand_bytes(rand[:])
	for i in 0..<32 { strings.write_byte(&b, rand[i]) }
	strings.write_byte(&b, 0) // session_id
	encode_u16(&b, 0x1301)   // AES-128-GCM-SHA256
	strings.write_byte(&b, 0) // compression

	ext: strings.Builder
	// ServerHello supported_versions: bare 2-byte selected version.
	sv: strings.Builder
	encode_u16(&sv, VERSION_TLS13)
	encode_extension(&ext, EXT_SUPPORTED_VERSIONS, transmute([]byte)(strings.to_string(sv)))
	// key_share.
	ks: strings.Builder
	// ServerHello key_share: group + key_exchange (len-prefixed key), no total-length prefix.
	encode_u16(&ks, GROUP_X25519)
	encode_u16(&ks, 32)
	for i in 0..<32 { strings.write_byte(&ks, ss.srv_pub[i]) }
	encode_extension(&ext, EXT_KEY_SHARE, transmute([]byte)(strings.to_string(ks)))

	ext_body := transmute([]byte)(strings.to_string(ext))
	encode_u16(&b, u16(len(ext_body)))
	for i in 0..<len(ext_body) { strings.write_byte(&b, ext_body[i]) }
	delete(ext_body)
	return transmute([]byte)(strings.to_string(b))
}

// _derive_secrets mirrors the client's key schedule at the CH..SH boundary
// and the CH..SF boundary, so the scripted server holds the same traffic
// secrets the client will compute.
_derive_secrets :: proc(ss: ^Scripted_Server) {
	c := ss.cipher
	hl := hash_len(c)

	zero := make([]byte, hl)
	defer delete(zero)
	early := _hkdf_extract(c, zero, zero)
	defer delete(early)
	derived := derive_secret(early, "derived", nil, c)
	defer delete(derived)
	hs_secret := _hkdf_extract(c, derived, ss.shared)
	ss.handshake_secret = hs_secret

	ch_sh := th_sum(&ss.th)
	defer delete(ch_sh)
	ss.client_hs_secret = derive_secret(hs_secret, "c hs traffic", ch_sh, c)
	ss.server_hs_secret = derive_secret(hs_secret, "s hs traffic", ch_sh, c)
}

// _derive_app_secrets is called after the server's Finished is added to the
// transcript, to compute the application traffic secrets.
_derive_app_secrets :: proc(ss: ^Scripted_Server) {
	c := ss.cipher
	hl := hash_len(c)
	derived := derive_secret(ss.handshake_secret, "derived", nil, c)
	defer delete(derived)
	zero := make([]byte, hl)
	defer delete(zero)
	master := _hkdf_extract(c, derived, zero)
	defer delete(master)
	ch_sf := th_sum(&ss.th)
	defer delete(ch_sf)
	ss.app_client_secret = derive_secret(master, "c ap traffic", ch_sf, c)
	ss.app_server_secret = derive_secret(master, "s ap traffic", ch_sf, c)
}

// _build_encrypted_flight coalesces EncryptedExtensions + Certificate +
// CertificateVerify + Finished into one record, sealed under the server's
// handshake traffic keys.
_build_encrypted_flight :: proc(ss: ^Scripted_Server) -> []byte {
	// EncryptedExtensions (empty).
	ee_msg: strings.Builder
	strings.write_byte(&ee_msg, 0x08) // EncryptedExtensions
	encode_u24(&ee_msg, 4)
	encode_u16(&ee_msg, 0) // no extensions
	ee_bytes := transmute([]byte)(strings.to_string(ee_msg))
	th_update(&ss.th, ee_bytes)

	// Certificate.
	cert_msg: strings.Builder
	strings.write_byte(&cert_msg, 0x0b) // Certificate
	cert_body: strings.Builder
	strings.write_byte(&cert_body, 0) // request context
	encode_u24(&cert_body, len(ss.cert_der))
	for i in 0..<len(ss.cert_der) { strings.write_byte(&cert_body, ss.cert_der[i]) }
	encode_u16(&cert_body, 0) // no cert extensions
	cb := transmute([]byte)(strings.to_string(cert_body))
	encode_u24(&cert_msg, len(cb))
	for i in 0..<len(cb) { strings.write_byte(&cert_msg, cb[i]) }
	cert_bytes := transmute([]byte)(strings.to_string(cert_msg))
	delete(cb)
	th_update(&ss.th, cert_bytes)

	// CertificateVerify (Ed25519).
	ch_cert := th_sum(&ss.th)
	defer delete(ch_cert)
	prefix := "TLS 1.3, server CertificateVerify"
	signed: strings.Builder
	for _ in 0..<64 { strings.write_byte(&signed, ' ') }
	for i in 0..<len(prefix) { strings.write_byte(&signed, prefix[i]) }
	strings.write_byte(&signed, 0)
	for i in 0..<len(ch_cert) { strings.write_byte(&signed, ch_cert[i]) }
	signed_bytes := transmute([]byte)(strings.to_string(signed))
	sig := make([]byte, 64)
	ed25519.sign(&ss.priv, signed_bytes, sig)
	defer delete(sig)
	defer delete(signed_bytes)

	cv_msg: strings.Builder
	strings.write_byte(&cv_msg, 0x0f) // CertificateVerify
	encode_u24(&cv_msg, 2 + len(sig))
	encode_u16(&cv_msg, SIG_ED25519)
	for i in 0..<len(sig) { strings.write_byte(&cv_msg, sig[i]) }
	cv_bytes := transmute([]byte)(strings.to_string(cv_msg))
	th_update(&ss.th, cv_bytes)

	// Finished.
	finished_key := hkdf_expand_label(ss.server_hs_secret, "finished", nil, hash_len(ss.cipher), ss.cipher)
	defer delete(finished_key)
	ch_cv := th_sum(&ss.th)
	defer delete(ch_cv)
	verify_data := _hmac_hash(ss.cipher, finished_key, ch_cv)
	defer delete(verify_data)

	fin_msg: strings.Builder
	strings.write_byte(&fin_msg, 0x14) // Finished
	encode_u24(&fin_msg, len(verify_data))
	for i in 0..<len(verify_data) { strings.write_byte(&fin_msg, verify_data[i]) }
	fin_bytes := transmute([]byte)(strings.to_string(fin_msg))
	th_update(&ss.th, fin_bytes)

	// Coalesce all four handshake messages into one body, then seal.
	parts := [][]byte{ee_bytes, cert_bytes, cv_bytes, fin_bytes}
	coalesced: strings.Builder
	for body in parts {
		for i in 0..<len(body) { strings.write_byte(&coalesced, body[i]) }
	}
	all := transmute([]byte)(strings.to_string(coalesced))
	delete(ee_bytes)
	delete(cert_bytes)
	delete(cv_bytes)
	delete(fin_bytes)

	// Derive app secrets now that the full server transcript is known.
	_derive_app_secrets(ss)

	// Seal under server handshake traffic keys.
	skey, siv := derive_traffic_keys(ss.server_hs_secret, ss.cipher)
	defer delete(skey)
	defer delete(siv)
	rec := record_seal(skey, siv, 0, all, CONTENT_HANDSHAKE, ss.cipher)
	delete(all)
	return rec
}

// ---- Tests -----------------------------------------------------------

// ClientHello encodes a valid, parseable ClientHello.
@(test)
test_client_hello_basic :: proc(t: ^testing.T) {
	log.info("== build_client_hello: encodes a valid ClientHello ==")
	hs, body := build_client_hello("api.example.com", []string{"http/1.1"})
	defer hs_destroy(hs)
	defer free(hs)
	defer delete(body)

	// legacy_version 0x0303, then 32 bytes random.
	expect_i(t, "version", int(body[0]) << 8 | int(body[1]), VERSION_TLS13)
	// Length sanity: a ClientHello with SNI + several extensions is > 100 bytes.
	expect_bool(t, "body is non-trivial", len(body) > 100, true)
	// x25519 public key is 32 bytes.
	expect_i(t, "x25519 pub len", len(hs.x_pub), 32)
	// SNI should be present: scan for the hostname bytes.
	found := false
	for i in 0..<len(body) - len("api.example.com") + 1 {
		if string(body[i:i + len("api.example.com")]) == "api.example.com" {
			found = true
			break
		}
	}
	expect_bool(t, "SNI contains hostname", found, true)
}

// ServerHello parsing: a well-formed ServerHello yields the cipher + key.
@(test)
test_server_hello_parse :: proc(t: ^testing.T) {
	log.info("== parse_server_hello: parses a well-formed ServerHello ==")
	// Build a minimal ServerHello body.
	pub: [32]byte
	for i in 0..<32 { pub[i] = u8(0xa0 + i) }
	rand: [32]byte
	crypto.rand_bytes(rand[:])

	body: strings.Builder
	encode_u16(&body, VERSION_TLS13)
	for i in 0..<32 { strings.write_byte(&body, rand[i]) }
	strings.write_byte(&body, 0) // session_id
	encode_u16(&body, 0x1301)   // AES-128-GCM
	strings.write_byte(&body, 0) // compression

	ext: strings.Builder
	// ServerHello supported_versions is a bare 2-byte selected version
	// (no list-length prefix — that is the ClientHello format).
	sv: strings.Builder
	encode_u16(&sv, VERSION_TLS13)
	encode_extension(&ext, EXT_SUPPORTED_VERSIONS, transmute([]byte)(strings.to_string(sv)))
	ks: strings.Builder
	// ServerHello key_share: group + key_exchange (len-prefixed key), no total-length prefix.
	encode_u16(&ks, GROUP_X25519)
	encode_u16(&ks, 32)
	for i in 0..<32 { strings.write_byte(&ks, pub[i]) }
	encode_extension(&ext, EXT_KEY_SHARE, transmute([]byte)(strings.to_string(ks)))
	ext_body := transmute([]byte)(strings.to_string(ext))
	encode_u16(&body, u16(len(ext_body)))
	for i in 0..<len(ext_body) { strings.write_byte(&body, ext_body[i]) }
	delete(ext_body)

	bytes := transmute([]byte)(strings.to_string(body))
	cipher, server_pub, ok := parse_server_hello(bytes)
	expect_bool(t, "parses ok", ok, true)
	expect_i(t, "cipher is AES-128-GCM", int(cipher), int(Cipher.AES_128_GCM_SHA256))
	expect_i(t, "server pub len", len(server_pub), 32)
	defer delete(server_pub)
}

// ServerHello with the TLS 1.2 downgrade sentinel is rejected.
@(test)
test_server_hello_downgrade_rejected :: proc(t: ^testing.T) {
	log.info("== parse_server_hello: rejects downgrade sentinel ==")
	rand: [32]byte
	for i in 0..<24 { rand[i] = 0x42 }
	// Last 8 bytes = DOWNGRD\x01 sentinel.
	rand[24] = 0x44; rand[25] = 0x4F; rand[26] = 0x57; rand[27] = 0x4E
	rand[28] = 0x47; rand[29] = 0x52; rand[30] = 0x44; rand[31] = 0x01

	body: strings.Builder
	encode_u16(&body, VERSION_TLS13)
	for i in 0..<32 { strings.write_byte(&body, rand[i]) }
	strings.write_byte(&body, 0)
	encode_u16(&body, 0x1301)
	strings.write_byte(&body, 0)
	ext: strings.Builder
	// ServerHello supported_versions is a bare 2-byte selected version
	// (no list-length prefix — that is the ClientHello format).
	sv: strings.Builder
	encode_u16(&sv, VERSION_TLS13)
	encode_extension(&ext, EXT_SUPPORTED_VERSIONS, transmute([]byte)(strings.to_string(sv)))
	ks: strings.Builder
	// ServerHello key_share: group + key_exchange (len-prefixed key), no total-length prefix.
	encode_u16(&ks, GROUP_X25519)
	encode_u16(&ks, 32)
	for i in 0..<32 { strings.write_byte(&ks, u8(i)) }
	encode_extension(&ext, EXT_KEY_SHARE, transmute([]byte)(strings.to_string(ks)))
	ext_body := transmute([]byte)(strings.to_string(ext))
	encode_u16(&body, u16(len(ext_body)))
	for i in 0..<len(ext_body) { strings.write_byte(&body, ext_body[i]) }
	delete(ext_body)

	bytes := transmute([]byte)(strings.to_string(body))
	_, _, ok := parse_server_hello(bytes)
	expect_bool(t, "downgrade rejected", ok, false)
}

// The marquee test: a full handshake against the scripted server.
@(test)
test_full_handshake :: proc(t: ^testing.T) {
	log.info("== do_client_handshake: full handshake vs scripted server ==")

	cert_der, priv, cok := make_self_signed_ed25519("test.server")
	expect_bool(t, "cert generated", cok, true)
	defer delete(cert_der)

	ss: Scripted_Server
	ss.cert_der = cert_der
	ss.priv = priv
	defer ss_destroy(&ss)

	link: Record_Link = {
		data  = &ss,
		read  = ss_read,
		write = ss_write,
	}

	// The self-signed cert is its own trust anchor.
	anchor, aok := x509.parse(cert_der)
	expect_bool(t, "anchor parses", aok == .None, true)
	roots := [](^x509.Certificate){&anchor}

	conn, ok := do_client_handshake(&link, "test.server", roots)
	expect_bool(t, "handshake succeeds", ok, true)
	if conn != nil {
		// Verify the connection can seal and open application data.
		msg := b("hello over tls")
		wok := write_application_data(conn, msg)
		expect_bool(t, "write app data", wok, true)
		// We don't drive a server read here; just confirm no crash and close.
		close(conn)
		free(conn)
	}
	x509.destroy(&anchor)
}
