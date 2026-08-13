package kernel

// Canonical JSON (RFC 8785) + pure SHA-256. The hash substrate every other
// module signs against — byte-identical to the Rust/Wasm legs, so an op hashes
// the same on every target. No floats, no deps, no wall clock.

import "core:strings"
import "core:unicode/utf8"

// ---- Json type ----------------------------------------------------------

Json_Type :: enum i32 {
	Null,
	Bool,
	Int,
	String,
	Array,
	Object,
}

// Tag + separate fields (not a union): the tag names which field is active.
// Layout is not part of the contract — only serialize's output is.
Json :: struct {
	tag:    Json_Type,
	boolean: bool,
	integer: i64,
	str:    string,
	array:  []Json,
	object: map[string]Json,
}

nil_json    :: proc()                    -> Json { return Json{tag = .Null} }
bool_json   :: proc(b: bool)             -> Json { return Json{tag = .Bool,   boolean = b} }
int_json    :: proc(i: i64)              -> Json { return Json{tag = .Int,    integer = i} }
string_json :: proc(s: string)           -> Json { return Json{tag = .String, str = s} }
array_json  :: proc(a: []Json)           -> Json { return Json{tag = .Array,  array = a} }
object_json :: proc(o: map[string]Json)  -> Json { return Json{tag = .Object, object = o} }

object_empty :: proc() -> Json {
	return Json{tag = .Object, object = make(map[string]Json)}
}

// ---- helpers ------------------------------------------------------------

// clone_bytes copies a stack/static byte slice into an owned string — returning
// string(buf[:]) directly would dangle once the frame is reused.
clone_bytes :: proc(b: []u8) -> string {
	cp, _ := strings.clone(string(b), context.allocator)
	return cp
}

fmt_int :: proc(i: i64) -> string {
	if i == 0 { return "0" }
	neg := i < 0
	n := i
	if neg { n = -n }
	buf: [24]u8
	pos := len(buf)
	for n > 0 {
		pos -= 1
		buf[pos] = u8('0' + n % 10)
		n /= 10
	}
	if neg {
		pos -= 1
		buf[pos] = '-'
	}
	return clone_bytes(buf[pos:])
}

hex4 :: proc(v: u16) -> string {
	hex := "0123456789abcdef"
	b: [4]u8
	x := v
	for i in 0..<4 {
		b[3 - i] = hex[x & 0xf]
		x >>= 4
	}
	return clone_bytes(b[:])
}

hex8 :: proc(v: u32) -> string {
	hex := "0123456789abcdef"
	b: [8]u8
	x := v
	for i in 0..<8 {
		b[7 - i] = hex[x & 0xf]
		x >>= 4
	}
	return clone_bytes(b[:])
}

sort_keys :: proc(keys: []string) {
	// insertion sort — key lists in this codebase are tiny (a node's fields)
	for i in 1..<len(keys) {
		j := i
		for j > 0 && keys[j] < keys[j-1] {
			keys[j], keys[j-1] = keys[j-1], keys[j]
			j -= 1
		}
	}
}

rune_to_string :: proc(r: rune) -> string {
	b, n := utf8.encode_rune(r)
	return clone_bytes(b[:n])
}

// to_string borrows the builder's internal buffer, so we must copy before
// destroying — otherwise the returned string dangles.
builder_to_owned :: proc(sb: ^strings.Builder) -> string {
	raw := strings.to_string(sb^)
	cp, _ := strings.clone(raw, context.allocator)
	strings.builder_destroy(sb)
	return cp
}

// ---- serialize (RFC 8785: sorted keys, no whitespace) -------------------

serialize :: proc(j: Json) -> string {
	sb: strings.Builder
	strings.builder_init(&sb)
	write(j, &sb)
	return builder_to_owned(&sb)
}

write :: proc(j: Json, sb: ^strings.Builder) {
	switch j.tag {
	case .Null:   strings.write_string(sb, "null")
	case .Bool:   if j.boolean { strings.write_string(sb, "true") } else { strings.write_string(sb, "false") }
	case .Int:    strings.write_string(sb, fmt_int(j.integer))
	case .String:
		strings.write_byte(sb, '"')
		for c in j.str {
			switch c {
			case '"':  strings.write_string(sb, "\\\"")
			case '\\': strings.write_string(sb, "\\\\")
			case '\n': strings.write_string(sb, "\\n")
			case '\r': strings.write_string(sb, "\\r")
			case '\t': strings.write_string(sb, "\\t")
			case:
				if int(c) < 0x20 { strings.write_string(sb, "\\u"); strings.write_string(sb, hex4(u16(c))) } else { strings.write_rune(sb, c) }
			}
		}
		strings.write_byte(sb, '"')
	case .Array:
		strings.write_byte(sb, '[')
		for v, i in j.array {
			if i > 0 { strings.write_byte(sb, ',') }
			write(v, sb)
		}
		strings.write_byte(sb, ']')
	case .Object:
		strings.write_byte(sb, '{')
		keys: [dynamic]string
		for k, _ in j.object { append(&keys, k) }
		sort_keys(keys[:])
		for k, i in keys {
			if i > 0 { strings.write_byte(sb, ',') }
			write(string_json(k), sb)
			strings.write_byte(sb, ':')
			write(j.object[k], sb)
		}
		strings.write_byte(sb, '}')
	}
}

// ---- SHA-256 (pure, no deps) -------------------------------------------

rotr :: proc(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32 - n)) }

sha256 :: proc(data: []u8) -> string {
	h: [8]u32 = {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	}

	padded: [dynamic]u8
	for x in data { append(&padded, x) }
	bit_len := u64(len(data)) * 8
	append(&padded, 0x80)
	for (len(padded) % 64) != 56 { append(&padded, 0x00) }
	append(&padded,
		u8((bit_len >> 56) & 0xff), u8((bit_len >> 48) & 0xff),
		u8((bit_len >> 40) & 0xff), u8((bit_len >> 32) & 0xff),
		u8((bit_len >> 24) & 0xff), u8((bit_len >> 16) & 0xff),
		u8((bit_len >> 8) & 0xff), u8(bit_len & 0xff))

	k: [64]u32 = {
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	}

	for start := 0; start < len(padded); start += 64 {
		chunk := padded[start:start+64]
		w: [64]u32
		for i in 0..<16 {
			j := i * 4
			w[i] = u32(chunk[j])<<24 | u32(chunk[j+1])<<16 | u32(chunk[j+2])<<8 | u32(chunk[j+3])
		}
		for i in 16..<64 {
			s0 := rotr(w[i-15], 7) ~ rotr(w[i-15], 18) ~ (w[i-15] >> 3)
			s1 := rotr(w[i-2], 17) ~ rotr(w[i-2], 19) ~ (w[i-2] >> 10)
			w[i] = w[i-16] + s0 + w[i-7] + s1
		}

		a, b, c, d, e, f, g, hv := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
		for i in 0..<64 {
			s1 := rotr(e, 6) ~ rotr(e, 11) ~ rotr(e, 25)
			ch := (e & f) ~ (~e & g)
			t1 := hv + s1 + ch + k[i] + w[i]
			s0 := rotr(a, 2) ~ rotr(a, 13) ~ rotr(a, 22)
			maj := (a & b) ~ (a & c) ~ (b & c)
			t2 := s0 + maj
			hv, g, f, e = g, f, e, d + t1
			d, c, b, a = c, b, a, t1 + t2
		}
		h[0] += a; h[1] += b; h[2] += c; h[3] += d
		h[4] += e; h[5] += f; h[6] += g; h[7] += hv
	}

	sb_out: strings.Builder
	strings.builder_init(&sb_out)
	for v in h { strings.write_string(&sb_out, hex8(v)) }
	return builder_to_owned(&sb_out)
}

// ---- parse (recursive descent, depth-bounded) ---------------------------

MAX_PARSE_DEPTH :: 128

ParseError :: struct {
	msg: string,
}

parse :: proc(s: string) -> (Json, ParseError) {
	i := 0
	j, err := parse_value(s, &i, 0)
	if err.msg != "" { return nil_json(), err }
	skip_ws(s, &i)
	if i < len(s) { return nil_json(), ParseError{"unexpected trailing characters"} }
	return j, {}
}

skip_ws :: proc(s: string, i: ^int) {
	for i^ < len(s) {
		c := s[i^]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' { i^ += 1 } else { break }
	}
}

parse_value :: proc(s: string, i: ^int, depth: int) -> (Json, ParseError) {
	if depth > MAX_PARSE_DEPTH { return nil_json(), ParseError{"JSON nesting exceeds depth 128"} }
	skip_ws(s, i)
	if i^ >= len(s) { return nil_json(), ParseError{"unexpected end of input"} }
	c := s[i^]
	switch {
	case c == '{': return parse_object(s, i, depth + 1)
	case c == '[': return parse_array(s, i, depth + 1)
	case c == '"': return parse_string_json(s, i)
	case c == 'n': return parse_null(s, i)
	case c == 't', c == 'f': return parse_bool(s, i)
	case c == '-', c >= '0' && c <= '9': return parse_number(s, i)
	}
	{
		esb: strings.Builder
		strings.builder_init(&esb)
		strings.write_string(&esb, "unexpected character: '")
		strings.write_rune(&esb, rune(c))
		strings.write_byte(&esb, '\'')
		return nil_json(), ParseError{builder_to_owned(&esb)}
	}
}

parse_null :: proc(s: string, i: ^int) -> (Json, ParseError) {
	if i^ + 4 <= len(s) && s[i^:i^+4] == "null" { i^ += 4; return nil_json(), {} }
	return nil_json(), ParseError{"expected null"}
}

parse_bool :: proc(s: string, i: ^int) -> (Json, ParseError) {
	if i^ + 4 <= len(s) && s[i^:i^+4] == "true"  { i^ += 4; return bool_json(true), {} }
	if i^ + 5 <= len(s) && s[i^:i^+5] == "false" { i^ += 5; return bool_json(false), {} }
	return nil_json(), ParseError{"expected boolean"}
}

parse_number :: proc(s: string, i: ^int) -> (Json, ParseError) {
	start := i^
	if s[i^] == '-' { i^ += 1 }
	if i^ >= len(s) || s[i^] < '0' || s[i^] > '9' { return nil_json(), ParseError{"expected digits"} }
	for i^ < len(s) {
		c := s[i^]
		if c >= '0' && c <= '9' { i^ += 1 } else { break }
	}
	// reject floats
	for i^ < len(s) {
		c := s[i^]
		if c == '.' || c == 'e' || c == 'E' { return nil_json(), ParseError{"floats are rejected"} }
		break
	}
	n, ok := parse_i64(s[start:i^])
	if !ok { return nil_json(), ParseError{"invalid integer"} }
	return int_json(n), {}
}

parse_i64 :: proc(s: string) -> (i64, bool) {
	if len(s) == 0 { return 0, false }
	neg := false
	idx := 0
	if s[0] == '-' { neg = true; idx = 1 }
	if idx >= len(s) { return 0, false }
	n: i64 = 0
	for idx < len(s) {
		c := s[idx]
		if c < '0' || c > '9' { return 0, false }
		n = n * 10 + i64(c - '0')
		idx += 1
	}
	if neg { n = -n }
	return n, true
}

parse_string_json :: proc(s: string, i: ^int) -> (Json, ParseError) {
	i^ += 1 // opening quote
	sb: strings.Builder
	strings.builder_init(&sb)
	for i^ < len(s) {
		c := s[i^]
		if c == '"' { i^ += 1; return string_json(builder_to_owned(&sb)), {} }
		if c == '\\' {
			i^ += 1
			if i^ >= len(s) { strings.builder_destroy(&sb); return nil_json(), ParseError{"invalid escape"} }
			e := s[i^]
			switch e {
			case '"':  strings.write_string(&sb, "\"")
			case '\\': strings.write_string(&sb, "\\")
			case '/':  strings.write_string(&sb, "/")
			case 'b':  strings.write_string(&sb, "\x08")
			case 'f':  strings.write_string(&sb, "\x0c")
			case 'n':  strings.write_string(&sb, "\n")
			case 'r':  strings.write_string(&sb, "\r")
			case 't':  strings.write_string(&sb, "\t")
			case 'u':
				if i^ + 4 >= len(s) { strings.builder_destroy(&sb); return nil_json(), ParseError{"truncated escape"} }
				hex := s[i^+1:i^+5]
				code, ok := parse_hex32(hex)
				if !ok { strings.builder_destroy(&sb); return nil_json(), ParseError{"invalid unicode"} }
				strings.write_string(&sb, rune_to_string(rune(code)))
				i^ += 4
			case: strings.builder_destroy(&sb); return nil_json(), ParseError{"invalid escape"}
			}
			i^ += 1
		} else {
			strings.write_rune(&sb, rune(c))
			i^ += 1
		}
	}
	strings.builder_destroy(&sb)
	return nil_json(), ParseError{"unclosed string"}
}

parse_hex32 :: proc(s: string) -> (u32, bool) {
	if len(s) != 4 { return 0, false }
	n: u32 = 0
	for idx in 0..<len(s) {
		c := s[idx]
		d: u32
		switch {
		case c >= '0' && c <= '9': d = u32(c - '0')
		case c >= 'a' && c <= 'f': d = u32(c - 'a' + 10)
		case c >= 'A' && c <= 'F': d = u32(c - 'A' + 10)
		case: return 0, false
		}
		n = n * 16 + d
	}
	return n, true
}

parse_array :: proc(s: string, i: ^int, depth: int) -> (Json, ParseError) {
	i^ += 1 // '['
	skip_ws(s, i)
	if i^ < len(s) && s[i^] == ']' { i^ += 1; return array_json([]Json{}), {} }
	arr: [dynamic]Json
	for {
		v, err := parse_value(s, i, depth)
		if err.msg != "" { return nil_json(), err }
		append(&arr, v)
		skip_ws(s, i)
		if i^ >= len(s) { return nil_json(), ParseError{"expected ',' or ']'"} }
		if s[i^] == ']' { i^ += 1; return array_json(arr[:]), {} }
		if s[i^] != ',' { return nil_json(), ParseError{"expected ',' or ']'"} }
		i^ += 1
		skip_ws(s, i)
	}
}

parse_object :: proc(s: string, i: ^int, depth: int) -> (Json, ParseError) {
	i^ += 1 // '{'
	skip_ws(s, i)
	m := make(map[string]Json)
	if i^ < len(s) && s[i^] == '}' { i^ += 1; return object_json(m), {} }
	for {
		skip_ws(s, i)
		key_json, err := parse_value(s, i, depth)
		if err.msg != "" { return nil_json(), err }
		if key_json.tag != .String { return nil_json(), ParseError{"keys must be strings"} }
		key := key_json.str
		skip_ws(s, i)
		if i^ >= len(s) || s[i^] != ':' { return nil_json(), ParseError{"expected ':'"} }
		i^ += 1
		val, verr := parse_value(s, i, depth)
		if verr.msg != "" { return nil_json(), verr }
		m[key] = val
		skip_ws(s, i)
		if i^ >= len(s) { return nil_json(), ParseError{"expected ',' or '}'"} }
		if s[i^] == '}' { i^ += 1; return object_json(m), {} }
		if s[i^] != ',' { return nil_json(), ParseError{"expected ',' or '}'"} }
		i^ += 1
		skip_ws(s, i)
	}
}
