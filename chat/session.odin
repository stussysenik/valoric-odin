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
	scroll:         f32, // scroll offset in pixels
	max_scroll:     f32,
	total_height:   f32,
	provider:       Provider,
	kernel_log:     k.Log, // append-only audit log; fold is source of truth
}

PROMPT_MAX :: 4096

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
}

// End streaming. Transitions Streaming -> Idle and clears the target.
session_end_stream :: proc(s: ^Session) {
	if s.stream_target >= 0 && s.stream_target < len(s.messages) {
		s.messages[s.stream_target].streaming = false
	}
	s.stream_target = -1
	attempt_transition(s, .Idle)
}

// Submit the current input. Records the human message and clears the input,
// but stays in .Composing — the Composing -> Awaiting transition is owned by
// session_begin_stream (the moment the golem bubble is allocated). Keeping
// the transition in one place makes the machine's edge ownership obvious.
session_submit :: proc(s: ^Session, t: u64) -> bool {
	if len(s.input) == 0 { return false }
	session_add(s, .Human, s.input, t)
	s.input = ""
	s.cursor = 0
	return true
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
