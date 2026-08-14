package chat

import "core:strings"
import net_transport "vo:net"

// Stream transport interface.
//
// The session and the room advance a response by polling a Stream; they do
// not know or care whether the bytes come from a mock (offline/demo) or a real
// SSE-over-TCP transport (see net/). This is the seam that lets the app move
// from "demo tokens" to "live model" without touching the UI, the session
// state machine, or the room.
//
// Odin idiom: a vtable of function pointers on a struct, matching the
// `render.Renderer` pattern already in this codebase. `data` holds the
// concrete state; the procs close over it.

Stream :: struct {
	data   : rawptr,
	poll   : proc(data: rawptr, dt: f64) -> (token: string, ok : bool),
	done   : proc(data: rawptr) -> bool,
	close  : proc(data: rawptr),
	active : bool,
}

// A no-op stream for a session that is not currently receiving. `poll` and
// `done` are harmless; `close` is a no-op. Every session is initialized with
// one of these so the room can always call poll without nil-checking.
stream_none :: proc(s: ^Stream) {
	s.data   = nil
	s.poll   = _stream_poll_none
	s.done   = _stream_done_none
	s.close  = _stream_close_none
	s.active = false
}

_stream_poll_none   :: proc(_: rawptr, _: f64) -> (string, bool) { return "", false }
_stream_done_none   :: proc(_: rawptr) -> bool { return true }
_stream_close_none  :: proc(_: rawptr) {}


// ---- Mock implementation (offline / demo) -------------------------------

MockStream :: struct {
	tokens : []string,
	idx    : int,
	delay  : f64,
	accum  : f64,
}

// Open a mock stream on `s` that will yield `tokens` one at a time, one per
// `delay` seconds. Replaces whatever stream was there before.
stream_open_mock :: proc(s: ^Stream, tokens: []string, delay: f64 = 0.08) {
	m := new(MockStream)
	m.tokens = tokens
	m.idx    = 0
	m.delay  = delay
	m.accum  = 0
	s.data   = rawptr(m)
	s.poll   = _mock_poll
	s.done   = _mock_done
	s.close  = _mock_close
	s.active  = true
}

_mock_poll :: proc(d: rawptr, dt: f64) -> (token: string, ok: bool) {
	m := (^MockStream)(d)
	if m.idx >= len(m.tokens) { return "", false }
	m.accum += dt
	if m.accum >= m.delay {
		m.accum = 0
		token = m.tokens[m.idx]
		m.idx += 1
		return token, true
	}
	return "", false
}

_mock_done :: proc(d: rawptr) -> bool {
	m := (^MockStream)(d)
	return m.idx >= len(m.tokens)
}

_mock_close :: proc(d: rawptr) {
	if d == nil { return }
	free((^MockStream)(d))
}


// ---- Real SSE-over-TCP transport --------------------------------------
//
// Wires the same Stream vtable to the net/ transport. This is what stands in
// for the mock when a real provider is configured: the UI, session state
// machine, and room are unchanged — only the bytes' origin differs.
//
// The request body is the OpenAI-compatible chat-completions JSON. There is no
// core:json in this Odin, so build_request_body hand-rolls just enough JSON
// encoder for this shape (a string-escaping object/array builder). It is not a
// general serializer; it covers exactly the fields this app sends.

// Map our Role enum to the wire role strings. System messages are dropped from
// the wire body here only if empty; the provider decides system-prompt handling.
role_to_wire :: proc(r: Role) -> string {
	switch r {
	case .Human:  return "user"
	case .Golem:  return "assistant"
	case .System: return "system"
	}
	return "user"
}

// Minimal JSON string escaping per RFC 8255 §7: quote, backslash, and control
// chars. Returns a builder-ready slice (caller wraps in quotes).
json_escape :: proc(b: ^strings.Builder, s: string) {
	for i in 0..<len(s) {
		c := s[i]
		switch c {
		case '"':  strings.write_string(b, `\"`)
		case '\\': strings.write_string(b, `\\`)
		case '\n': strings.write_string(b, `\n`)
		case '\r': strings.write_string(b, `\r`)
		case '\t': strings.write_string(b, `\t`)
		case:
			if c < 0x20 {
				// \uXXXX for other control chars — rare in chat text.
				strings.write_string(b, fmt_uhex(int(c)))
			} else {
				strings.write_byte(b, c)
			}
		}
	}
}

// \u00XX helper for control-char escaping.
fmt_uhex :: proc(n: int) -> string {
	hex := "0123456789abcdef"
	hi := (n >> 4) & 0xF
	lo := n & 0xF
	return strings.concatenate([]string{`\u00`, string([]u8{hex[hi]}), string([]u8{hex[lo]})})
}

// Build the JSON request body for a chat-completions call from the session's
// message history. Omits empty messages (e.g. the in-flight streaming bubble).
build_request_body :: proc(model: string, messages: []Message) -> string {
	b: strings.Builder
	strings.write_string(&b, `{"model":"`)
	json_escape(&b, model)
	strings.write_string(&b, `","stream":true,"messages":[`)
	first := true
	for &m in messages {
		text := message_text(&m)
		if text == "" { continue }
		if !first { strings.write_byte(&b, ',') }
		first = false
		strings.write_string(&b, `{"role":"`)
		strings.write_string(&b, role_to_wire(m.role))
		strings.write_string(&b, `","content":"`)
		json_escape(&b, text)
		strings.write_string(&b, `"}`)
	}
	strings.write_string(&b, `]}`)
	return strings.to_string(b)
}

// Open a real stream: dial the provider, POST the chat-completions request, and
// switch the Stream's vtable to the non-blocking net/ transport. On any
// connect/send failure the stream is left done so the room ends it cleanly.
//
// `history` is the message array to send; pass the session's `messages` slice.
stream_open_net :: proc(s: ^Stream, provider: Provider, history: []Message) {
	ns := new(net_transport.NetStream)

	host := provider.host
	body := build_request_body(provider.model, history)

	// HTTP/1.1 request. Connection: close keeps the server-driven FIN unambiguous
	// (SSE streams terminate when the server closes; we don't rely on chunked
	// encoding parsing). No core:net TLS, so this is plaintext HTTP.
	req: strings.Builder
	strings.write_string(&req, "POST ")
	strings.write_string(&req, provider.path)
	strings.write_string(&req, " HTTP/1.1\r\nHost: ")
	strings.write_string(&req, host)
	strings.write_string(&req, "\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nConnection: close\r\n")
	if provider.api_key != "" {
		strings.write_string(&req, "Authorization: Bearer ")
		strings.write_string(&req, provider.api_key)
		strings.write_string(&req, "\r\n")
	}
	strings.write_string(&req, "Content-Length: ")
	strings.write_string(&req, fmt_d(len(body)))
	strings.write_string(&req, "\r\n\r\n")
	strings.write_string(&req, body)
	request := strings.to_string(req)

	if !net_transport.stream_open(ns, host, int(provider.port), request) {
		s.data = rawptr(ns) // net_close frees it
		s.active = true
		s.close = net_transport.net_close
		return
	}

	s.data = rawptr(ns)
	s.poll = net_transport.net_poll
	s.done = net_transport.net_done
	s.close = net_transport.net_close
	s.active = true
}
