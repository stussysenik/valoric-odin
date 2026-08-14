package chat

import "core:fmt"
import "core:strings"
import k "vo:kernel"

// Chat session state. The conversation the user is having.
Session :: struct {
	id:             u64, // stable session id, assigned by the Room
	messages:       [dynamic]Message,
	next_id:        u64,
	input:          string,
	cursor:         int, // byte offset into input
	stream_target:  int, // index of message being streamed into, or -1
	state:          Session_State,
	stream:         Stream, // transport: mock now, real SSE via net/ later
	stream_tick:    f64, // last frame time for animation
	kernel_state:   k.State, // incremental fold cache of kernel_log (O(1) read)
	kernel_folded:  int, // events already folded into kernel_state
	scroll:         f32, // scroll offset in pixels
	max_scroll:     f32,
	total_height:   f32,
	provider:       Provider,
	kernel_log:     k.Log, // append-only audit log; fold is source of truth
}

PROMPT_MAX :: 4096

// Kernel audit trail. Each session records a compact, integer-only trace of
// its activity into its own kernel_log. The log is the source of truth for the
// session counters the UI displays — never the `messages` array length, which
// is a cache. Folding the log reproduces the counts; coalesce groups a whole
// streaming reply (MarkOpen..MarkClose) into one reversible gesture op.
//
// Path scheme: "chat" node holds `human` and `golem` token counters; the
// "stream" path carries gesture boundaries around a reply so coalesce treats
// the entire reply as one undoable unit.
Kernel_Node :: "chat"
Kernel_Human_Field :: "human"
Kernel_Golem_Field :: "golem"
Kernel_Stream_Path :: "stream"

// Append one event to the session's kernel log and fold ONLY the new events
// into the cached kernel_state. Because the log is append-only, the cache is
// always exactly `fold(full log)` — a pure derivation, never a second source
// of truth. Folding incrementally keeps recording O(1) per event (amortized),
// never a whole-log replay per token.
_kernel_record :: proc(s: ^Session, t: u64, w: k.Writer, kind: k.Kind, payload: k.Payload) {
	k.log_append(&s.kernel_log, t, w, kind, payload)
	remaining := k.log_len(&s.kernel_log) - s.kernel_folded
	if remaining > 0 {
		all := k.log_events(&s.kernel_log)
		s.kernel_state = k.fold_from(&s.kernel_state, all[len(all)-remaining:])
		s.kernel_folded = len(all)
	}
}

// Convenience: record a counter field on the "chat" node.
_kernel_set :: proc(s: ^Session, field: string, value: i64, w: k.Writer, t: u64) {
	fields := make(map[string]k.OptI64)
	fields[field] = k.opt_value(value)
	_kernel_record(s, t, w, .Set, k.Payload{path = Kernel_Node, fields = fields})
}

// Read a counter from the folded cache. Returns 0 if absent.
_kernel_counter :: proc(s: ^Session, field: string) -> i64 {
	if v, ok := k.state_field(&s.kernel_state, Kernel_Node, field); ok { return v }
	return 0
}

// Session lifecycle
session_init :: proc(s: ^Session, provider: Provider) {
	s.messages = nil
	s.next_id = 1
	s.input = ""
	s.cursor = 0
	s.stream_target = -1
	s.state = .Idle
	stream_none(&s.stream)
	s.stream_tick = 0
	s.kernel_state = k.state_default()
	s.kernel_folded = 0
	s.scroll = 0
	s.max_scroll = 0
	s.total_height = 0
	s.provider = provider
	k.log_init(&s.kernel_log)
}

session_destroy :: proc(s: ^Session) {
	s.stream.close(s.stream.data)
	delete(s.messages)
}

// Add a complete message
session_add :: proc(s: ^Session, role: Role, text: string, t: u64) {
	m := message_init(s.next_id, role, t)
	if text != "" { message_append(&m, text) }
	s.next_id += 1
	append(&s.messages, m)
}

// Begin streaming into a new golem message. Transitions Composing -> Awaiting.
session_begin_stream :: proc(s: ^Session, t: u64) -> bool {
	if !attempt_transition(s, .Awaiting) { return false }
	m := message_init(s.next_id, .Golem, t)
	m.streaming = true
	s.next_id += 1
	append(&s.messages, m)
	s.stream_target = len(s.messages) - 1
	// Open the reply gesture: coalesce will group every token of this reply,
	// through the matching MarkClose, into a single reversible op.
	_kernel_record(s, t, .Golem, .MarkOpen, k.Payload{path = Kernel_Stream_Path})
	return true
}

// Append a token to the streaming message. The first token transitions
// Awaiting -> Streaming; the message is the source of truth for content and
// the kernel log is the audit trail.
session_stream_token :: proc(s: ^Session, token: string) {
	if s.stream_target < 0 || s.stream_target >= len(s.messages) { return }
	if s.state == .Awaiting {
		attempt_transition(s, .Streaming)
	}
	message_append(&s.messages[s.stream_target], token)
	// Audit: count this token. Read the running total from the fold cache and
	// record total+1. Recording stays O(1) per token thanks to the incremental
	// fold; the log is the source of truth, the cache its pure projection.
	_kernel_set(s, Kernel_Golem_Field, _kernel_counter(s, Kernel_Golem_Field) + 1, .Golem, u64(s.stream_tick * 1000))
}

// End streaming. Transitions Streaming -> Idle and clears the target.
session_end_stream :: proc(s: ^Session) {
	if s.stream_target >= 0 && s.stream_target < len(s.messages) {
		s.messages[s.stream_target].streaming = false
	}
	s.stream_target = -1
	attempt_transition(s, .Idle)
	// Close the reply gesture opened in begin_stream.
	_kernel_record(s, u64(s.stream_tick * 1000), .Golem, .MarkClose, k.Payload{path = Kernel_Stream_Path})
}

// Submit the current input. Records the human message and clears the input,
// but stays in .Composing — the Composing -> Awaiting transition is owned by
// session_begin_stream (the moment the golem bubble is allocated). Keeping
// the transition in one place makes the machine's edge ownership obvious.
session_submit :: proc(s: ^Session, t: u64) -> bool {
	if len(s.input) == 0 { return false }
	// Establish the .Composing state this proc is documented to "stay in". The
	// input layer may focus the box later, but a submit is itself the gesture
	// that the user composed something — owning Idle -> Composing here keeps
	// the machine consistent even when input events don't carry focus. After
	// this, .Composing -> .Awaiting (owned by begin_stream) is a legal edge.
	if s.state == .Idle {
		attempt_transition(s, .Composing)
	}
	session_add(s, .Human, s.input, t)
	s.input = ""
	s.cursor = 0
	// Audit: one more human message. Read the running total from the fold cache,
	// record the incremented value. The log is the durable record; the cache is
	// just fold(log), so this can never drift.
	_kernel_set(s, Kernel_Human_Field, _kernel_counter(s, Kernel_Human_Field) + 1, .Human, t)
	return true
}

// Kernel-derived counters. These read the fold cache, so the number the UI
// displays is always `fold(kernel_log)` — never a separate tally that could
// drift from the durable record.
session_human_count :: proc(s: ^Session) -> i64 {
	return _kernel_counter(s, Kernel_Human_Field)
}
session_golem_tokens :: proc(s: ^Session) -> i64 {
	return _kernel_counter(s, Kernel_Golem_Field)
}
session_kernel_events :: proc(s: ^Session) -> int {
	return k.log_len(&s.kernel_log)
}

// Input handling
input_insert :: proc(s: ^Session, text: string) {
	cur := s.cursor
	if cur > len(s.input) { cur = len(s.input) }
	if cur > 0 && cur < len(s.input) {
		s.input = strings.concatenate([]string{s.input[:cur], text, s.input[cur:]})
	} else if cur <= 0 {
		s.input = strings.concatenate([]string{text, s.input})
	} else {
		s.input = strings.concatenate([]string{s.input, text})
	}
	s.cursor = cur + len(text)
}

input_backspace :: proc(s: ^Session) {
	if s.cursor <= 0 { return }
	cur := s.cursor
	if cur > 1 && cur < len(s.input) {
		s.input = strings.concatenate([]string{s.input[:cur-1], s.input[cur:]})
	} else if cur >= len(s.input) {
		s.input = s.input[:cur-1]
	} else {
		s.input = s.input[cur:]
	}
	s.cursor = cur - 1
}

input_delete :: proc(s: ^Session) {
	cur := s.cursor
	if cur >= len(s.input) { return }
	if cur > 0 {
		s.input = strings.concatenate([]string{s.input[:cur], s.input[cur+1:]})
	} else {
		s.input = s.input[1:]
	}
}

input_left :: proc(s: ^Session) {
	if s.cursor > 0 { s.cursor -= 1 }
}

input_right :: proc(s: ^Session) {
	if s.cursor < len(s.input) { s.cursor += 1 }
}

input_home :: proc(s: ^Session) { s.cursor = 0 }

input_end :: proc(s: ^Session) { s.cursor = len(s.input) }

// Input text as string
input_text :: proc(s: ^Session) -> string {
	return s.input
}

// Provider config
Provider :: struct {
	host:    string,
	port:    i32,
	path:    string,
	model:   string,
	api_key: string,
	stream:  bool,
}

provider_openai :: proc(key: string, model: string) -> Provider {
	return Provider{
		host = "api.openai.com",
		port = 443,
		path = "/v1/chat/completions",
		model = model,
		api_key = key,
		stream = true,
	}
}

// For local / non-streaming mock
provider_local :: proc(host: string, port: i32, path: string) -> Provider {
	return Provider{
		host = host,
		port = port,
		path = path,
		model = "local",
		stream = true,
	}
}
