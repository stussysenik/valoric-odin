package net_transport

// Real streaming transport: SSE-over-plaintext-TCP.
//
// This is the production seam the MockStream stands in for. The chat session
// and the room advance a response by polling a `chat.Stream`; they do not know
// or care whether bytes come from a mock or from this real HTTP/SSE transport.
// That seam is what lets the app move from "demo tokens" to "live model"
// without touching the UI, the session state machine, or the room.
//
// Design: this package is deliberately chat-agnostic. It owns no chat types and
// its vtable procs close over a `rawptr`, so `chat` can import `net` without
// creating a cycle (chat would otherwise need net for the open-proc, net would
// otherwise need chat for the Stream vtable). Request *serialization* lives in
// chat/ (it needs chat.Message); socket ownership, the non-blocking read loop,
// and SSE framing live here.
//
// BOUNDARY (honest, not faked): core:net exposes no TLS, so this speaks
// plaintext HTTP only. That covers local / dev LLM servers (Ollama, vllm,
// llama.cpp, a TLS-terminating proxy) which serve the OpenAI-compatible
// `/v1/chat/completions` SSE shape this parses. Direct-to-HTTPS endpoints
// (e.g. api.openai.com:443) need a TLS layer that is out of scope here. The
// local demo still routes through MockStream; the real transport is selected
// for non-mock providers.

import "core:net"
import "core:strings"

READ_BUF_SZ :: 4096

// Append one byte to a builder (core:strings has no single-byte writer).
write_byte :: proc(b: ^strings.Builder, c: u8) {
	strings.write_string(b, string([]u8{c}))
}

// State for one live SSE stream. Passed to the vtable procs as a rawptr.
NetStream :: struct {
	socket : net.TCP_Socket,
	accum  : [dynamic]u8, // unconsumed bytes; SSE events are parsed out of here
	done   : bool,
}

// stream_open dials `host:port`, sends the already-built HTTP `request`
// (headers + body, constructed in chat/), then switches the socket to
// non-blocking so the read loop never stalls the UI thread. Returns false on
// any connect/send failure (the stream is left `done` so the room ends it).
stream_open :: proc(ns: ^NetStream, host: string, port: int, request: string) -> bool {
	ns.accum = nil
	ns.done = false

	sock, d_err := net.dial_tcp(host, port)
	if d_err != nil {
		ns.done = true
		return false
	}
	ns.socket = sock

	if !send_all(ns, request) {
		ns.done = true
		net.close(ns.socket)
		return false
	}

	// From here on, reads must not block the UI thread: a slow or silent
	// server makes recv_tcp return .Would_Block instead of stalling.
	if b_err := net.set_blocking(ns.socket, false); b_err != nil {
		ns.done = true
		net.close(ns.socket)
		return false
	}
	return true
}

// send_all writes the full request. The socket is still blocking here (we
// switch to non-blocking only after), so each send either succeeds, writes
// partially, or fails — we loop until done.
send_all :: proc(ns: ^NetStream, request: string) -> bool {
	remaining := transmute([]u8)request
	for len(remaining) > 0 {
		n, err := net.send_tcp(ns.socket, remaining)
		if err != nil {
			if err == .Would_Block { continue }
			return false
		}
		if n == 0 { return false }
		remaining = remaining[n:]
	}
	return true
}

// net_poll: the vtable `read` proc. Yields one token per call. Each poll does
// one non-blocking read, parses every complete SSE event out of the
// accumulator, and returns the first token found (the room calls back next
// frame for the rest).
net_poll :: proc(data: rawptr, _: f64) -> (token: string, ok: bool) {
	ns := (^NetStream)(data)
	if ns.done { return }

	buf: [READ_BUF_SZ]u8
	n, err := net.recv_tcp(ns.socket, buf[:])
	if err != nil {
		// No data right now: UI stays responsive, try next frame. Any error is
		// otherwise terminal (closed, reset, unreachable, unknown).
		if err == .Would_Block || err == .Timeout || err == .Interrupted {
			return
		}
		ns.done = true
		return
	}
	if n == 0 { // graceful close
		ns.done = true
		return
	}

	for i in 0..<n {
		append(&ns.accum, buf[i])
	}

	// Each poll may complete several events; return the first token and leave
	// the rest in `accum` to be picked off by subsequent polls.
	if tok := drain_one(ns); tok != "" {
		return tok, true
	}
	return
}

// drain_one parses SSE events out of ns.accum and shifts the frontmost
// complete event's token into the return value, advancing past consumed bytes.
// SSE: a blank line (\n\n) delimits events; each event carries one or more
// `data: <json>` lines. We join an event's data lines and extract the token.
drain_one :: proc(ns: ^NetStream) -> string {
	data := ns.accum
	pos := 0
	for {
		idx := -1
		for i in pos..<len(data) - 1 {
			if data[i] == '\n' && data[i + 1] == '\n' {
				idx = int(i)
				break
			}
		}
		if idx == -1 { break } // no complete event yet

		event := transmute(string)(data[pos:idx])
		if tok := event_token(event); tok != "" {
			// Advance past this event's delimiter; keep the rest for later.
			// (Cannot assign a slice straight onto a dynamic array, so copy.)
			tail := data[idx + 2:]
			new_accum: [dynamic]u8
			for b in tail { append(&new_accum, b) }
			ns.accum = new_accum
			return tok
		}
		// Empty / header event (e.g. the HTTP header block) — skip it.
		pos = idx + 2
	}
	return ""
}

// event_token extracts the first token of text from one SSE event's data
// lines. Focused on the OpenAI-compatible chat-completions chunk shape:
//   data: {"choices":[{"delta":{"content":"<token>"},...}]}
// Multiple data: lines are concatenated per the SSE spec; the first `content`
// value found is returned. Returns "" for events with no text (e.g. the
// terminal `data: [DONE]` or a `finish_reason`-only chunk).
event_token :: proc(event: string) -> string {
	payload := ""
	rest := event
	// Split into lines on `\n`, processing EVERY line including the last (which
	// has no trailing newline — `cut_line` reports that via ok=false).
	for {
		line, ok := cut_line(rest)
		if strings.has_prefix(line, "data:") {
			v := strings.trim_space(line[5:])
			payload = strings.concatenate([]string{payload, v})
		}
		if !ok do break
		rest = rest[(len(line) + 1):] // +1 for the \n we split on
	}
	if payload == "" || payload == "[DONE]" || payload == "[done]" {
		return ""
	}
	if c := extract_content(payload); c != "" {
		return c
	}
	return ""
}

// cut_line returns the text before the next `\n` and whether a `\n` was found
// (ok=false means `line` is the final, unterminated line of the input).
cut_line :: proc(s: string) -> (line: string, ok: bool) {
	for i in 0..<len(s) {
		if s[i] == '\n' {
			return s[:i], true
		}
	}
	return s, false
}

// extract_content pulls the first JSON string value at key `content` out of a
// payload like {...,"content":"<value>",...}. A focused scanner for that exact
// shape — not a general JSON parser (none ships in core, and general JSON is
// out of scope for a transport). Handles the escapes that appear in real
// output: \" and \\ .
extract_content :: proc(payload: string) -> string {
	key := `"content"`
	start_i := -1
	// Scan for the key as a JSON member (preceded by `{` or `,` and whitespace).
	for i in 0..<len(payload) - len(key) + 1 {
		if payload[i] == '"' && payload[i:i + len(key)] == key {
			before := i > 0 ? payload[i - 1] : '{'
			if before == '{' || before == ',' || before == ' ' || before == '\t' {
				start_i = int(i)
				break
			}
		}
	}
	if start_i == -1 { return "" }

	// Walk past `"content"` and any whitespace to the ':' and then the '"'.
	i := start_i + len(key)
	for i < len(payload) && (payload[i] == ' ' || payload[i] == '\t') { i += 1 }
	if i >= len(payload) || payload[i] != ':' { return "" }
	i += 1
	for i < len(payload) && (payload[i] == ' ' || payload[i] == '\t') { i += 1 }
	if i >= len(payload) || payload[i] != '"' { return "" }
	i += 1 // now at first char of the string value

	// Read the JSON string value, honoring \" and \\ escapes.
	b: strings.Builder
	for i < len(payload) {
		c := payload[i]
		if c == '\\' && i + 1 < len(payload) {
			write_byte(&b, payload[i + 1])
			i += 2
			continue
		}
		if c == '"' { break } // closing quote
		write_byte(&b, c)
		i += 1
	}
	return strings.to_string(b)
}

// net_done / net_close: the vtable `done` and `close` procs.
net_done :: proc(data: rawptr) -> bool {
	return ((^NetStream)(data)).done
}

net_close :: proc(data: rawptr) {
	ns := (^NetStream)(data)
	if ns == nil { return }
	net.close(ns.socket)
	delete(ns.accum)
	free(ns)
}
