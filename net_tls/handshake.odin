package net_tls

// TLS 1.3 client handshake (RFC 8446 §4) and the encrypted connection it
// produces. This is the stateful layer on top of the crypto core (crypto.odin):
// it encodes ClientHello, parses the server's flight, drives the key schedule
// across the early→handshake→application transitions, verifies the server
// certificate chain and the CertificateVerify/Finished MACs, and yields a
// TLS_Conn that seals/opens application-data records.
//
// The handshake talks to its peer through a Record_Link — a two-proc seam
// (read/write raw records) — so the whole state machine can be driven by a
// scripted peer in tests, exactly the way the SSE transport is driven by a
// MockStream. Production wires the link to a TCP socket; tests wire it to a
// buffer playing a server's replies. The handshake owns all crypto; the link
// just moves bytes.

import "core:crypto"
import "core:crypto/ecdsa"
import "core:crypto/ed25519"
import "core:crypto/hash"
import "core:crypto/hmac"
import "core:crypto/hkdf"
import "core:crypto/rsa"
import "core:crypto/x25519"
import "core:crypto/x509"
import "core:net"
import "core:strings"
import "core:time"

// ---- Constants (RFC 8446 §6) ----------------------------------------

// Signature schemes we advertise and can verify in CertificateVerify.
SIG_ECDSA_SECP256R1_SHA256 :: 0x0403
SIG_RSA_PSS_RSAE_SHA256    :: 0x0804
SIG_RSA_PKCS1_SHA256       :: 0x0401
SIG_ED25519                :: 0x0807

// Named groups we offer / accept in key_share.
GROUP_SECP256R1 :: 0x0017
GROUP_X25519    :: 0x001d

// Extension types.
EXT_SERVER_NAME           :: 0x0000
EXT_SUPPORTED_GROUPS      :: 0x000a
EXT_SIGNATURE_ALGORITHMS  :: 0x000d
EXT_ALPN                  :: 0x0010
EXT_SUPPORTED_VERSIONS    :: 0x002b
EXT_KEY_SHARE             :: 0x0033
EXT_PSK_KEY_EXCHANGE_MODES :: 0x002d

// TLS 1.3 version, and the legacy record version used on the wire.
VERSION_TLS13     :: 0x0303
VERSION_TLS12     :: 0x0303 // legacy_record_version is 0x0303 in TLS 1.3
HANDSHAKE_VERSION :: 0x0303

CONTENT_HANDSHAKE     :: 22
CONTENT_APPLICATION   :: 23

// ---- Record link seam ------------------------------------------------

// Record_Link moves raw TLS records (5-byte header + body) between the
// handshake and its peer. Production: TCP. Tests: a scripted buffer.
Record_Link :: struct {
	data  : rawptr,
	read  : proc(data: rawptr) -> (record: []byte, ok : bool),
	write : proc(data: rawptr, record: []byte) -> bool,
}

// ---- TLS connection (post-handshake) ---------------------------------

// TLS_Conn seals and opens application-data records on one encrypted
// channel. After do_client_handshake succeeds, the caller sends the HTTP
// request through write_application_data and reads the response through
// read_application_data — both go through the AEAD record layer.
TLS_Conn :: struct {
	link        : ^Record_Link,
	cipher      : Cipher,
	server_key  : []byte, // application traffic, server -> client
	server_iv   : []byte,
	client_key  : []byte, // application traffic, client -> server
	client_iv   : []byte,
	server_seq  : u64,
	client_seq  : u64,
}

// write_application_data seals one or more application-data records and writes
// them. A single write may exceed one record's plaintext budget; we split at
// 16KB (RFC 8446 §5.1 max is 16384 + 1 for inner type, but we keep one
// record per call for simplicity — chat requests/responses are small).
write_application_data :: proc(conn: ^TLS_Conn, plaintext: []byte) -> bool {
	info := cipher_info(conn.cipher)
	max_plain := 16384
	off := 0
	for off < len(plaintext) {
		end := off + max_plain
		if end > len(plaintext) { end = len(plaintext) }
		chunk := plaintext[off:end]
		rec := record_seal(conn.client_key, conn.client_iv, conn.client_seq, chunk, CONTENT_APPLICATION, conn.cipher)
		if len(rec) == 0 { return false }
		conn.client_seq += 1
		if !conn.link.write(conn.link.data, rec) {
			delete(rec)
			return false
		}
		delete(rec)
		off = end
	}
	return true
}

// read_application_data reads one record, opens it, and returns the plaintext.
// Returns ok=false on auth failure or I/O error.
read_application_data :: proc(conn: ^TLS_Conn) -> (plaintext: []byte, ok: bool) {
	raw, rok := conn.link.read(conn.link.data)
	if !rok || len(raw) == 0 {
		return
	}
	inner_ct, pt, open_ok := record_open(conn.server_key, conn.server_iv, conn.server_seq, raw, conn.cipher)
	delete(raw)
	if !open_ok {
		delete(pt)
		return
	}
	conn.server_seq += 1
	if inner_ct != CONTENT_APPLICATION {
		// Alert or other inner type — treat as a read failure for now.
		delete(pt)
		return
	}
	return pt, true
}

// close zero-frees the traffic keys and drops the link reference.
close :: proc(conn: ^TLS_Conn) {
	if conn.server_key != nil { delete(conn.server_key) }
	if conn.server_iv  != nil { delete(conn.server_iv)  }
	if conn.client_key != nil { delete(conn.client_key) }
	if conn.client_iv  != nil { delete(conn.client_iv)  }
	conn^ = {}
}

// ---- Handshake state -------------------------------------------------

// HS drives one client handshake. It holds the transcript hash, the x25519
// ephemeral keypair, and the secrets as they are derived.
HS :: struct {
	link        : ^Record_Link,
	th          : Transcript_Hash,
	cipher      : Cipher,          // negotiated suite
	x_priv      : [32]byte,        // our x25519 ephemeral scalar
	x_pub       : [32]byte,        // our x25519 ephemeral public key
	shared      : []byte,          // x25519 shared secret
	handshake_traffic_secret : []byte,
	server_traffic_secret     : []byte, // handshake phase, server->client
	client_traffic_secret     : []byte, // handshake phase, client->server
	app_server_traffic_secret : []byte, // application phase
	app_client_traffic_secret : []byte,
	server_seq  : u64,
	client_seq  : u64,
}

hs_destroy :: proc(hs: ^HS) {
	if hs.shared                      != nil { delete(hs.shared)                      }
	if hs.handshake_traffic_secret    != nil { delete(hs.handshake_traffic_secret)    }
	if hs.server_traffic_secret       != nil { delete(hs.server_traffic_secret)       }
	if hs.client_traffic_secret       != nil { delete(hs.client_traffic_secret)       }
	if hs.app_server_traffic_secret   != nil { delete(hs.app_server_traffic_secret)   }
	if hs.app_client_traffic_secret   != nil { delete(hs.app_client_traffic_secret)   }
}

// ---- Byte-level encoding helpers -------------------------------------

// u16/32 big-endian writers over a builder.
encode_u16 :: proc(b: ^strings.Builder, v: u16) {
	strings.write_byte(b, u8((v >> 8) & 0xff))
	strings.write_byte(b, u8(v & 0xff))
}

encode_u24 :: proc(b: ^strings.Builder, v: int) {
	strings.write_byte(b, u8((v >> 16) & 0xff))
	strings.write_byte(b, u8((v >> 8) & 0xff))
	strings.write_byte(b, u8(v & 0xff))
}

encode_u32 :: proc(b: ^strings.Builder, v: u32) {
	strings.write_byte(b, u8((v >> 24) & 0xff))
	strings.write_byte(b, u8((v >> 16) & 0xff))
	strings.write_byte(b, u8((v >> 8) & 0xff))
	strings.write_byte(b, u8(v & 0xff))
}

// opaque<len> prefixed bytes.
encode_bytes_u8 :: proc(b: ^strings.Builder, data: []byte) {
	strings.write_byte(b, u8(len(data)))
	for i in 0..<len(data) { strings.write_byte(b, data[i]) }
}

encode_bytes_u16 :: proc(b: ^strings.Builder, data: []byte) {
	encode_u16(b, u16(len(data)))
	for i in 0..<len(data) { strings.write_byte(b, data[i]) }
}

// Extension: u16 type + opaque<16> body.
encode_extension :: proc(b: ^strings.Builder, ext_type: u16, body: []byte) {
	encode_u16(b, ext_type)
	encode_u16(b, u16(len(body)))
	for i in 0..<len(body) { strings.write_byte(b, body[i]) }
}

// ---- Byte-level decoding helpers -------------------------------------

// A Decoder walks a byte slice, advancing a cursor. Out-of-bounds reads return
// ok=false rather than panicking, so a malformed server flight fails the
// handshake cleanly instead of crashing the UI.
Decoder :: struct {
	data : []byte,
	pos  : int,
}

d_u8 :: proc(d: ^Decoder) -> (v: u8, ok: bool) {
	if d.pos + 1 > len(d.data) { return }
	v = d.data[d.pos]; d.pos += 1
	return v, true
}

d_u16 :: proc(d: ^Decoder) -> (v: u16, ok: bool) {
	if d.pos + 2 > len(d.data) { return }
	v = u16(d.data[d.pos]) << 8 | u16(d.data[d.pos + 1])
	d.pos += 2
	return v, true
}

d_u24 :: proc(d: ^Decoder) -> (v: int, ok: bool) {
	if d.pos + 3 > len(d.data) { return }
	v = int(d.data[d.pos]) << 16 | int(d.data[d.pos + 1]) << 8 | int(d.data[d.pos + 2])
	d.pos += 3
	return v, true
}

d_bytes :: proc(d: ^Decoder, n: int) -> (v: []byte, ok: bool) {
	if d.pos + n > len(d.data) { return }
	v = d.data[d.pos:d.pos + n]
	d.pos += n
	return v, true
}

// opaque<8>: length is a single byte.
d_opaque8 :: proc(d: ^Decoder) -> (v: []byte, ok: bool) {
	n, nok := d_u8(d); if !nok { return }
	return d_bytes(d, int(n))
}

// opaque<16>: length is two bytes.
d_opaque16 :: proc(d: ^Decoder) -> (v: []byte, ok: bool) {
	n, nok := d_u16(d); if !nok { return }
	return d_bytes(d, int(n))
}

// opaque<24>: length is three bytes.
d_opaque24 :: proc(d: ^Decoder) -> (v: []byte, ok: bool) {
	n, nok := d_u24(d); if !nok { return }
	return d_bytes(d, n)
}

// ---- ClientHello -----------------------------------------------------

// build_client_hello encodes a TLS 1.3 ClientHello and returns the raw
// handshake message body (without the record header). It also fills hs.x_pub
// with the ephemeral x25519 public key so the shared secret can be computed
// once ServerHello arrives. `hostname` goes in the SNI extension; `alpn` is
// the list of protocols to offer (e.g. ["http/1.1"]).
build_client_hello :: proc(hostname: string, alpn: []string) -> (hs: ^HS, body: []byte) {
	hs = new(HS)
	crypto.rand_bytes(hs.x_priv[:])
	x25519.scalarmult_basepoint(hs.x_pub[:], hs.x_priv[:])

	b: strings.Builder

	// legacy_version
	encode_u16(&b, VERSION_TLS13)

	// random (32 bytes)
	rand: [32]byte
	crypto.rand_bytes(rand[:])
	for i in 0..<32 { strings.write_byte(&b, rand[i]) }

	// legacy_session_id (empty)
	strings.write_byte(&b, 0)

	// cipher_suites: offer the mandatory AES-128-GCM first, then the others.
	encode_u16(&b, u16(2 * 3))
	suites := []Cipher{.AES_128_GCM_SHA256, .AES_256_GCM_SHA384, .CHACHA20_POLY1305_SHA256}
	for suite in suites {
		// Cipher suite IANA codes.
		code: u16
		switch suite {
		case .AES_128_GCM_SHA256:     code = 0x1301
		case .AES_256_GCM_SHA384:     code = 0x1302
		case .CHACHA20_POLY1305_SHA256: code = 0x1303
		}
		encode_u16(&b, code)
	}

	// legacy_compression_methods: null only
	strings.write_byte(&b, 1)
	strings.write_byte(&b, 0)

	// extensions — build the body, then prefix with its length.
	ext: strings.Builder

	// server_name (SNI)
	if len(hostname) > 0 {
		sni: strings.Builder
		// Name list: one entry, name_type=0 (hostname).
		encode_u16(&sni, u16(1 + 1 + 2 + len(hostname))) // total name list length
		strings.write_byte(&sni, 0) // host_name
		encode_u16(&sni, u16(len(hostname)))
		for i in 0..<len(hostname) { strings.write_byte(&sni, hostname[i]) }
		encode_extension(&ext, EXT_SERVER_NAME, transmute([]byte)(strings.to_string(sni)))
	}

	// supported_versions: TLS 1.3 only.
	sv: strings.Builder
	strings.write_byte(&sv, 2) // inner length
	encode_u16(&sv, VERSION_TLS13)
	encode_extension(&ext, EXT_SUPPORTED_VERSIONS, transmute([]byte)(strings.to_string(sv)))

	// supported_groups: x25519 + secp256r1.
	sg: strings.Builder
	encode_u16(&sg, u16(2 * 2))
	encode_u16(&sg, GROUP_X25519)
	encode_u16(&sg, GROUP_SECP256R1)
	encode_extension(&ext, EXT_SUPPORTED_GROUPS, transmute([]byte)(strings.to_string(sg)))

	// key_share: our x25519 public key.
	ks: strings.Builder
	encode_u16(&ks, u16(2 + 2 + 32)) // list length
	encode_u16(&ks, GROUP_X25519)
	encode_u16(&ks, 32)
	for i in 0..<32 { strings.write_byte(&ks, hs.x_pub[i]) }
	encode_extension(&ext, EXT_KEY_SHARE, transmute([]byte)(strings.to_string(ks)))

	// signature_algorithms.
	sa: strings.Builder
	encode_u16(&sa, u16(2 * 4))
	encode_u16(&sa, SIG_ECDSA_SECP256R1_SHA256)
	encode_u16(&sa, SIG_RSA_PSS_RSAE_SHA256)
	encode_u16(&sa, SIG_ED25519)
	encode_u16(&sa, SIG_RSA_PKCS1_SHA256)
	encode_extension(&ext, EXT_SIGNATURE_ALGORITHMS, transmute([]byte)(strings.to_string(sa)))

	// ALPN: protocol-name list. Compute the list length up front (sum of
	// 1-byte-len-prefixed names) so we can write it before the entries.
	if len(alpn) > 0 {
		list_len := 0
		for p in alpn { list_len += 1 + len(p) }
		ap: strings.Builder
		encode_u16(&ap, u16(list_len))
		for p in alpn {
			encode_bytes_u8(&ap, transmute([]byte)(p))
		}
		encode_extension(&ext, EXT_ALPN, transmute([]byte)(strings.to_string(ap)))
	}

	ext_body := transmute([]byte)(strings.to_string(ext))
	encode_u16(&b, u16(len(ext_body)))
	for i in 0..<len(ext_body) { strings.write_byte(&b, ext_body[i]) }
	delete(ext_body)

	return hs, transmute([]byte)(strings.to_string(b))
}

// wrap_record prepends a TLS record header (type, version, length) to a body.
wrap_record :: proc(body: []byte, content_type: u8) -> []byte {
	hdr_len := 5 + len(body)
	hdr := make([]byte, hdr_len)
	hdr[0] = content_type
	hdr[1] = 0x03
	hdr[2] = 0x03
	hdr[3] = u8((len(body) >> 8) & 0xff)
	hdr[4] = u8(len(body) & 0xff)
	copy(hdr[5:], body)
	return hdr
}

// ---- ServerHello parsing ---------------------------------------------

// parse_server_hello reads a ServerHello body, validates the downgrade
// sentinels, and returns the selected cipher suite and the server's x25519
// public key. Returns ok=false on any structural or version mismatch.
parse_server_hello :: proc(body: []byte) -> (cipher: Cipher, server_pub: []byte, ok: bool) {
	d := Decoder{data = body}

	// legacy_version must be 0x0303.
	ver, vok := d_u16(&d); if !vok || ver != VERSION_TLS13 { return }

	// random: reject the TLS 1.2/1.1 downgrade sentinels (RFC 8446 §4.1.3).
	rand, rok := d_bytes(&d, 32); if !rok { return }
	if _is_downgrade_sentinel_12(rand) { return }

	// legacy_session_id echo (skip).
	_, sok := d_opaque8(&d); if !sok { return }

	// cipher_suite.
	cs, cok := d_u16(&d); if !cok { return }
	switch cs {
	case 0x1301: cipher = .AES_128_GCM_SHA256
	case 0x1302: cipher = .AES_256_GCM_SHA384
	case 0x1303: cipher = .CHACHA20_POLY1305_SHA256
	case: return
	}

	// legacy_compression_method must be 0.
	cmp, cok2 := d_u8(&d); if !cok2 || cmp != 0 { return }

	// extensions.
	ext_total, eok := d_u16(&d); if !eok { return }
	ext_end := d.pos + int(ext_total)
	found_sv := false
	found_ks := false
	for d.pos < ext_end {
		et, etok := d_u16(&d); if !etok { return }
		eb, eebok := d_opaque16(&d); if !eebok { return }
		ed := Decoder{data = eb}
		switch et {
		case EXT_SUPPORTED_VERSIONS:
			// 2-byte selected version.
			sv, svok := d_u16(&ed); if !svok || sv != VERSION_TLS13 { return }
			found_sv = true
		case EXT_KEY_SHARE:
			// group + opaque<16> key.
			grp, gok := d_u16(&ed); if !gok { return }
			if grp != GROUP_X25519 { return } // we only offered x25519
			klen, klok := d_u16(&ed); if !klok || int(klen) != 32 { return }
			spok: bool
			server_pub, spok = d_bytes(&ed, 32); if !spok { return }
			found_ks = true
		}
	}
	if !found_sv || !found_ks { return }
	return cipher, server_pub, true
}

// _is_downgrade_sentinel_12 reports whether the ServerHello.random matches
// the TLS 1.2 downgrade sentinel (last 8 bytes). TLS 1.1 sentinel is similar
// but rare; we check the 1.2 one which is what matters for TLS 1.3 servers.
_is_downgrade_sentinel_12 :: proc(rand: []byte) -> (ok: bool) {
	if len(rand) < 8 { return false }
	sentinel := [8]byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01}
	for i in 0..<8 {
		if rand[len(rand) - 8 + i] != sentinel[i] { return false }
	}
	return true
}

// ---- Key schedule transitions ----------------------------------------

// compute_shared derives the x25519 shared secret into hs.shared.
compute_shared :: proc(hs: ^HS, server_pub: []byte) -> (ok: bool) {
	if len(server_pub) != 32 { return false }
	hs.shared = make([]byte, 32)
	x25519.scalarmult(hs.shared, hs.x_priv[:], server_pub)
	return true
}

// drive_handshake_keys advances the key schedule from (shared, CH..SH
// transcript) to the handshake traffic secrets, per RFC 8446 §7.1:
//   early_secret = HKDF-Extract(0, PSK=0)  [PSK=0 for full handshake]
//   handshake_secret = Derive-Secret(early_secret, "derived", "") + Extract(shared)
//   hs_traffic = Derive-Secret(handshake_secret, "c hs traffic"/"s hs traffic")
// We fold the transcript hash at the CH..SH boundary into derive_secret.
derive_handshake_traffic :: proc(hs: ^HS) {
	c := hs.cipher
	hl := hash_len(c)

	// early_secret = HKDF-Extract(salt=0, IKM=0). Implemented as HKDF-Expand
	// on a zero-length PRK with a zero salt: we replicate Extract by hashing.
	// Simplest correct form: early_secret = HKDF-Extract(0^hashlen, 0^hashlen).
	zero_ikm := make([]byte, hl)
	zero_salt := make([]byte, hl)
	defer delete(zero_ikm)
	defer delete(zero_salt)
	early := _hkdf_extract(c, zero_salt, zero_ikm)
	defer delete(early)

	// derived = Derive-Secret(early, "derived", "")
	derived := derive_secret(early, "derived", nil, c)
	defer delete(derived)

	// handshake_secret = Extract(derived, shared)
	hs_secret := _hkdf_extract(c, derived, hs.shared)
	// hs_secret is the new root; keep a reference via the traffic secrets.

	// client/server handshake traffic secrets.
	ch_sh := th_sum(&hs.th) // transcript hash at CH..SH
	defer delete(ch_sh)

	hs.client_traffic_secret = derive_secret(hs_secret, "c hs traffic", ch_sh, c)
	hs.server_traffic_secret = derive_secret(hs_secret, "s hs traffic", ch_sh, c)
	hs.handshake_traffic_secret = hs_secret
}

// derive_application_traffic advances from the handshake secret (and the
// CH..SF transcript) to the application traffic secrets and master secret.
derive_application_traffic :: proc(hs: ^HS) {
	c := hs.cipher
	hl := hash_len(c)

	// Derive-Secret(handshake_secret, "derived", "")
	derived := derive_secret(hs.handshake_traffic_secret, "derived", nil, c)
	defer delete(derived)

	// master_secret = Extract(derived, 0)
	zero_ikm := make([]byte, hl)
	defer delete(zero_ikm)
	master := _hkdf_extract(c, derived, zero_ikm)
	defer delete(master)

	ch_sf := th_sum(&hs.th) // transcript at CH..SF (client Finished not yet)
	defer delete(ch_sf)

	hs.app_client_traffic_secret = derive_secret(master, "c ap traffic", ch_sf, c)
	hs.app_server_traffic_secret = derive_secret(master, "s ap traffic", ch_sf, c)
}

// _hkdf_extract implements HKDF-Extract(salt, IKM) = HMAC-Hash(salt, IKM) by
// reusing hkdf.expand with the IKM as the info over a salt-derived PRK. The
// standard construction: PRK = HMAC(salt, IKM). We get PRK via
// hkdf.extract if available; otherwise HMAC via hmac.*. Here we use the
// hkdf.extract primitive directly.
_hkdf_extract :: proc(c: Cipher, salt, ikm: []byte) -> []byte {
	alg := cipher_info(c).hash_alg
	prk := make([]byte, hash.DIGEST_SIZES[alg])
	// hkdf.extract(algorithm, salt, ikm, prk)
	hkdf.extract(alg, salt, ikm, prk)
	return prk
}

// ---- Encrypted handshake read/write ----------------------------------

// read_encrypted_handshake reads one record, opens it under the server's
// handshake traffic keys, and returns the inner content type and body.
read_encrypted :: proc(hs: ^HS) -> (inner_ct: u8, body: []byte, ok: bool) {
	raw, rok := hs.link.read(hs.link.data)
	if !rok || len(raw) == 0 { return }
	skey, siv := _handshake_traffic_keys(hs, false)
	defer delete(skey)
	defer delete(siv)
	inner_ct, body, ok = record_open(skey, siv, hs.server_seq, raw, hs.cipher)
	delete(raw)
	if !ok { return }
	hs.server_seq += 1
	return inner_ct, body, true
}

// write_encrypted_handshake seals a handshake body under the client's
// handshake traffic keys and writes the record. The inner content type is
// HANDSHAKE (22); the outer record type is application_data (23).
write_encrypted :: proc(hs: ^HS, body: []byte) -> bool {
	ckey, civ := _handshake_traffic_keys(hs, true)
	defer delete(ckey)
	defer delete(civ)
	rec := record_seal(ckey, civ, hs.client_seq, body, CONTENT_HANDSHAKE, hs.cipher)
	if len(rec) == 0 { return false }
	hs.client_seq += 1
	if !hs.link.write(hs.link.data, rec) {
		delete(rec)
		return false
	}
	delete(rec)
	return true
}

// _handshake_traffic_keys derives the AEAD key+IV for the handshake phase.
// server=true yields the server->client keys.
_handshake_traffic_keys :: proc(hs: ^HS, client: bool) -> (key, iv: []byte) {
	if client {
		return derive_traffic_keys(hs.client_traffic_secret, hs.cipher)
	}
	return derive_traffic_keys(hs.server_traffic_secret, hs.cipher)
}

// ---- Certificate message ---------------------------------------------

// parse_certificate_message reads a Certificate handshake body and parses the
// leaf + any intermediates into x509.Certificate structs. Returns the parsed
// certs (leaf first) and whether parsing succeeded.
parse_certificate_message :: proc(body: []byte) -> (certs: []^x509.Certificate, ok: bool) {
	d := Decoder{data = body}
	// certificate_request_context (opaque<8>) — skip.
	_, cok := d_opaque8(&d); if !cok { return }
	// certificate_list (opaque<24>).
	list, lok := d_opaque24(&d); if !lok { return }
	ld := Decoder{data = list}
	dyn: [dynamic]^x509.Certificate
	for ld.pos < len(ld.data) {
		cert_data, cdok := d_opaque24(&ld); if !cdok { return }
		cert, cerr := x509.parse(cert_data)
		if cerr != .None {
			// Clean up already-parsed certs on failure.
			for c in dyn { x509.destroy(c); free(c) }
			delete(dyn)
			return
		}
		c := new(x509.Certificate)
		c^ = cert
		append(&dyn, c)
		// cert_entry extensions (opaque<16>) — skip.
		_, exok := d_opaque16(&ld)
		if !exok {
			for cc in dyn { x509.destroy(cc); free(cc) }
			delete(dyn)
			return
		}
	}
	certs = dyn[:]
	return certs, true
}

destroy_certs :: proc(certs: []^x509.Certificate) {
	for c in certs { x509.destroy(c); free(c) }
	delete(certs)
}

// ---- CertificateVerify -----------------------------------------------

// verify_certificate_verify checks the server's CertificateVerify signature
// over the transcript hash at the CH..Certificate boundary, using the leaf's
// public key and the advertised scheme.
verify_certificate_verify :: proc(hs: ^HS, certs: []^x509.Certificate, body: []byte) -> (ok: bool) {
	if len(certs) == 0 { return false }
	leaf := certs[0]

	d := Decoder{data = body}
	scheme, sok := d_u16(&d); if !sok { return }
	sig, sok2 := d_opaque16(&d); if !sok2 { return }

	// Signed content: 64 spaces + context string + 0x00 + transcript hash.
	prefix := "TLS 1.3, server CertificateVerify"
	signed: strings.Builder
	for _ in 0..<64 { strings.write_byte(&signed, ' ') }
	for i in 0..<len(prefix) { strings.write_byte(&signed, prefix[i]) }
	strings.write_byte(&signed, 0)
	ch_cert := th_sum(&hs.th)
	for i in 0..<len(ch_cert) { strings.write_byte(&signed, ch_cert[i]) }
	defer delete(ch_cert)
	signed_bytes := transmute([]byte)(strings.to_string(signed))

	switch {
	case scheme == SIG_ECDSA_SECP256R1_SHA256:
		if leaf.public_key_algorithm != .ECDSA_P256 { return false }
		pk := _ecdsa_pub_from_cert(leaf); if pk == nil { return false }
		defer ecdsa.public_key_clear(pk); defer free(pk)
		return ecdsa.verify_asn1(pk, .SHA256, signed_bytes, sig)
	case scheme == SIG_ED25519:
		if leaf.public_key_algorithm != .Ed25519 { return false }
		pk := _ed25519_pub_from_cert(leaf); if pk == nil { return false }
		defer ed25519.public_key_clear(pk); defer free(pk)
		return ed25519.verify(pk, signed_bytes, sig)
	case scheme == SIG_RSA_PSS_RSAE_SHA256, scheme == SIG_RSA_PKCS1_SHA256:
		if leaf.public_key_algorithm != .RSA { return false }
		pk := _rsa_pub_from_cert(leaf); if pk == nil { return false }
		defer rsa.public_key_clear(pk); defer free(pk)
		if scheme == SIG_RSA_PSS_RSAE_SHA256 {
			return rsa.verify_pss(pk, .SHA256, hash.DIGEST_SIZES[.SHA256], signed_bytes, sig)
		}
		return rsa.verify_pkcs1(pk, .SHA256, signed_bytes, sig)
	}
	return false
}

// _ecdsa_pub_from_cert builds an ecdsa.Public_Key from the leaf's EC point.
_ecdsa_pub_from_cert :: proc(cert: ^x509.Certificate) -> ^ecdsa.Public_Key {
	pk := new(ecdsa.Public_Key)
	if ecdsa.public_key_set_bytes(pk, .SECP256R1, cert.ec_point) {
		return pk
	}
	free(pk)
	return nil
}

_ed25519_pub_from_cert :: proc(cert: ^x509.Certificate) -> ^ed25519.Public_Key {
	pk := new(ed25519.Public_Key)
	if ed25519.public_key_set_bytes(pk, cert.ec_point) {
		return pk
	}
	free(pk)
	return nil
}

_rsa_pub_from_cert :: proc(cert: ^x509.Certificate) -> ^rsa.Public_Key {
	pk := new(rsa.Public_Key)
	if rsa.public_key_set_bytes(pk, cert.rsa_n, cert.rsa_e) {
		return pk
	}
	free(pk)
	return nil
}

// ---- Finished ---------------------------------------------------------

// verify_server_finished checks the server's Finished MAC under the server's
// handshake traffic secret and the CH..CertificateVerify transcript.
verify_server_finished :: proc(hs: ^HS, body: []byte) -> (ok: bool) {
	if u64(len(body)) != u64(hash_len(hs.cipher)) { return false }
	// finished_key = HKDF-Expand-Label(server_hs_secret, "finished", "", hashlen)
	finished_key := hkdf_expand_label(hs.server_traffic_secret, "finished", nil, hash_len(hs.cipher), hs.cipher)
	defer delete(finished_key)
	ch_cv := th_sum(&hs.th)
	defer delete(ch_cv)
	// HMAC(finished_key, transcript).
	// We compute HMAC via hmac.*; compare in constant time.
	expected := _hmac_hash(hs.cipher, finished_key, ch_cv)
	defer delete(expected)
	if len(expected) != len(body) { return false }
	// Constant-time compare.
	diff: u8
	for i in 0..<len(expected) { diff |= expected[i] ~ body[i] }
	return diff == 0
}

// build_client_finished seals and returns the client's Finished handshake body
// (the verify_data), to be sent as an encrypted handshake record.
build_client_finished :: proc(hs: ^HS) -> []byte {
	finished_key := hkdf_expand_label(hs.client_traffic_secret, "finished", nil, hash_len(hs.cipher), hs.cipher)
	defer delete(finished_key)
	ch_sf := th_sum(&hs.th) // transcript at CH..SF (server Finished consumed)
	defer delete(ch_sf)
	verify_data := _hmac_hash(hs.cipher, finished_key, ch_sf)
	return verify_data
}

// _hmac_hash computes HMAC-Hash(key, msg) using the cipher suite's hash.
_hmac_hash :: proc(c: Cipher, key, msg: []byte) -> []byte {
	alg := cipher_info(c).hash_alg
	dst := make([]byte, hash.DIGEST_SIZES[alg])
	hmac.sum(alg, dst, msg, key)
	return dst
}

// ---- The handshake driver --------------------------------------------

// do_client_handshake runs the full TLS 1.3 client handshake over hs.link and,
// on success, returns a TLS_Conn ready for application data. `roots` are the
// trust anchors for server certificate verification; `hostname` is the SNI and
// the name verified against the leaf. Returns ok=false on any failure (the
// caller closes the underlying socket).
do_client_handshake :: proc(link: ^Record_Link, hostname: string, roots: []^x509.Certificate) -> (conn: ^TLS_Conn, ok: bool) {
	hs: ^HS
	ch_body: []byte
	hs, ch_body = build_client_hello(hostname, []string{"http/1.1"})
	defer hs_destroy(hs)
	defer free(hs)
	hs.link = link
	th_init(&hs.th)

	// Feed ClientHello into the transcript, then send it as a plaintext record.
	th_update(&hs.th, ch_body)
	ch_rec := wrap_record(ch_body, CONTENT_HANDSHAKE)
	defer delete(ch_body)
	if !link.write(link.data, ch_rec) {
		delete(ch_rec)
		return
	}
	delete(ch_rec)

	// Read ServerHello (plaintext).
	sh_raw, rok := link.read(link.data)
	if !rok || len(sh_raw) == 0 { return }
	// Strip the 5-byte record header.
	if len(sh_raw) < 5 || sh_raw[0] != CONTENT_HANDSHAKE { delete(sh_raw); return }
	sh_body := sh_raw[5:]
	cipher, server_pub, sok := parse_server_hello(sh_body)
	delete(sh_raw)
	if !sok { return }
	hs.cipher = cipher
	th_update(&hs.th, sh_body)

	// Derive handshake traffic keys.
	if !compute_shared(hs, server_pub) { return }
	derive_handshake_traffic(hs)
	delete(server_pub)

	// Read the rest of the server's flight: EncryptedExtensions, Certificate,
	// CertificateVerify, Finished — each an encrypted record. The server may
	// coalesce several handshake messages into one record, so we loop on
	// records and dispatch by inner content type until we've seen Finished.
	certs: []^x509.Certificate
	defer destroy_certs(certs)
	seen_extensions := false
	seen_cert := false
	seen_cv := false
	seen_finished := false

	for !seen_finished {
		inner_ct, body, eok := read_encrypted(hs)
		if !eok { return }
		if inner_ct != CONTENT_HANDSHAKE {
			delete(body)
			return
		}
		// Each record may carry multiple handshake messages; parse them in
		// sequence from `body`.
		md := Decoder{data = body}
		for md.pos < len(md.data) {
			msg_start := md.pos
			msg_type, mtok := d_u8(&md); if !mtok { delete(body); return }
			msg_len, mlok := d_u24(&md); if !mlok { delete(body); return }
			msg, mbok := d_bytes(&md, msg_len); if !mbok { delete(body); return }

			// The transcript hash covers the FULL handshake message, including
			// the 4-byte header (type + length), per RFC 8446 §4.4.1. Hash the
			// header and body in one update so the transcript matches what the
			// peer signed (CertificateVerify/Finished).
			th_update(&hs.th, body[msg_start:md.pos])

			switch msg_type {
			case 0x08: // EncryptedExtensions
				// Minimal: just record we saw it. Extensions body ignored.
				seen_extensions = true
			case 0x0b: // Certificate
				parsed, pok := parse_certificate_message(msg)
				if !pok { return }
				certs = parsed
				seen_cert = true
			case 0x0f: // CertificateVerify
				if !verify_certificate_verify(hs, certs, msg) { return }
				seen_cv = true
			case 0x14: // Finished
				if !verify_server_finished(hs, msg) { return }
				seen_finished = true
			case 0x04: // NewSessionTicket (post-handshake) — ignore.
			case:
				// Unknown handshake message — abort.
				delete(body)
				return
			}
		}
		delete(body)
	}

	if !seen_cert || !seen_cv { return }

	// Verify the certificate chain against the trust store.
	if len(roots) > 0 && len(certs) > 0 {
		vo : x509.Verify_Options = {
			roots         = roots,
			intermediates = certs[1:], // everything above the leaf
			current_time  = time.now(),
			dns_name      = hostname,
			required_eku  = .Server_Auth,
		}
		chain, verr := x509.verify_chain(certs[0], vo)
		defer delete(chain)
		if verr != .None { return }
	}

	// Derive application traffic secrets.
	derive_application_traffic(hs)

	// Send client Finished (encrypted under client handshake traffic keys).
	fin_body := build_client_finished(hs)
	defer delete(fin_body)
	// Finished is a handshake message: prepend the handshake header.
	fin_msg: strings.Builder
	strings.write_byte(&fin_msg, 0x14) // Finished
	encode_u24(&fin_msg, len(fin_body))
	for i in 0..<len(fin_body) { strings.write_byte(&fin_msg, fin_body[i]) }
	fin_msg_bytes := transmute([]byte)(strings.to_string(fin_msg))
	if !write_encrypted(hs, fin_msg_bytes) {
		delete(fin_msg_bytes)
		return
	}
	delete(fin_msg_bytes)

	// Build the connection with application traffic keys.
	conn = new(TLS_Conn)
	conn.link = link
	conn.cipher = hs.cipher
	conn.server_key, conn.server_iv = derive_traffic_keys(hs.app_server_traffic_secret, hs.cipher)
	conn.client_key, conn.client_iv = derive_traffic_keys(hs.app_client_traffic_secret, hs.cipher)
	conn.server_seq = 0
	conn.client_seq = 0
	return conn, true
}
