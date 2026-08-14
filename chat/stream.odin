package chat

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
