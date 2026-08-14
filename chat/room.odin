package chat

// Room manager — the multi-session spine of the application.
//
// Research principle applied: isolate independent units of concurrency. Each
// chat session is a fully independent state machine with its own history and
// kernel log; the Room owns the set, the active one, and the transitions
// between them. The main loop asks the Room to tick, and the Room advances
// *every* session that has an in-flight stream — not just the visible one —
// so background chats keep progressing. This is what makes "many agents and
// chats operating at the same time" real rather than cosmetic.
//
// The Room also carries the app-level lifecycle state machine (the other half
// of the GUI state machine from state.odin). Session-level states describe
// one conversation; the app-level state describes the whole process.

import "core:fmt"
import "core:strings"

// App-level lifecycle. One per process. `Error` is recoverable: the room
// keeps running and the UI shows the message; the user can dismiss it.
App_State :: enum i32 {
	Initializing = 0,
	Running      = 1,
	Error        = 2,
	Shutdown     = 3,
}

app_state_str :: proc(s: App_State) -> string {
	switch s {
	case .Initializing: return "initializing"
	case .Running:      return "running"
	case .Error:        return "error"
	case .Shutdown:     return "shutdown"
	}
	return "?"
}

// App-level transitions. Shutdown is terminal; Error recovers to Running.
app_can_transition :: proc(from, to: App_State) -> bool {
	switch from {
	case .Initializing: return to == .Running || to == .Error
	case .Running:      return to == .Error || to == .Shutdown
	case .Error:        return to == .Running || to == .Shutdown
	case .Shutdown:     return false
	}
	return false
}

attempt_app_transition :: proc(room: ^Room, to: App_State) -> bool {
	if !app_can_transition(room.app_state, to) {
		return false
	}
	room.app_state = to
	return true
}

// The multi-session container.
Room :: struct {
	sessions:    [dynamic]Session,
	active:      int, // index of the focused session; 0 if exactly one
	next_id:     u64,
	app_state:   App_State,
	err_msg:     string, // valid only when app_state == .Error
}

// Lifecycle ----------------------------------------------------------------

room_init :: proc(room: ^Room, provider: Provider) {
	room.sessions = nil
	room.active = 0
	room.next_id = 1
	room.app_state = .Initializing
	room.err_msg = ""
	// The first session is the default chat; spawns in .Composing-ready Idle.
	room_spawn(room, provider)
	// The spawn above leaves us with one healthy session: the app is Running.
	attempt_app_transition(room, .Running)
}

room_destroy :: proc(room: ^Room) {
	for &s in room.sessions {
		session_destroy(&s)
	}
	delete(room.sessions)
	if room.err_msg != "" {
		delete(room.err_msg)
	}
}

// Spawn a new chat session (a new agent conversation). The caller may pass a
// distinct provider to back it with a different agent/model. The new session
// becomes active. Returns a pointer valid until the next mutation of the
// session array.
room_spawn :: proc(room: ^Room, provider: Provider) -> ^Session {
	append(&room.sessions, Session{})
	s := &room.sessions[len(room.sessions) - 1]
	session_init(s, provider)
	s.id = room.next_id
	room.next_id += 1
	room.active = len(room.sessions) - 1
	return s
}

// Spawn with a specific model label — convenience for "add agent" UI that
// picks a model. Keeps the provider host/path, overrides model + streaming.
room_spawn_model :: proc(room: ^Room, base: Provider, model: string) -> ^Session {
	p := base
	p.model = model
	p.stream = true
	return room_spawn(room, p)
}

// Close (destroy) a session by index. The active index is rebalanced. You
// cannot close the last session — there is always at least one chat.
room_close :: proc(room: ^Room, index: int) -> bool {
	if len(room.sessions) <= 1 { return false }
	if index < 0 || index >= len(room.sessions) { return false }
	session_destroy(&room.sessions[index])
	ordered_remove(&room.sessions, index)
	if room.active >= len(room.sessions) {
		room.active = len(room.sessions) - 1
	} else if room.active > index {
		room.active -= 1
	}
	return true
}

// Switch the active session.
room_switch :: proc(room: ^Room, index: int) -> bool {
	if index < 0 || index >= len(room.sessions) { return false }
	room.active = index
	return true
}

// Cycle to the next/previous session (for tab-like navigation).
room_next :: proc(room: ^Room) {
	if len(room.sessions) < 2 { return }
	room.active = (room.active + 1) % len(room.sessions)
}

// Accessors ----------------------------------------------------------------

room_active :: proc(room: ^Room) -> ^Session {
	assert(len(room.sessions) > 0, "Room has no sessions")
	return &room.sessions[room.active]
}

room_session :: proc(room: ^Room, index: int) -> ^Session {
	if index < 0 || index >= len(room.sessions) { return nil }
	return &room.sessions[index]
}

room_count :: proc(room: ^Room) -> int {
	return len(room.sessions)
}

// True if any session other than `except` is busy — lets the UI show a
// "background activity" indicator.
room_any_busy_except :: proc(room: ^Room, except: int) -> bool {
	for i in 0..<len(room.sessions) {
		if i == except { continue }
		if session_is_busy(&room.sessions[i]) { return true }
	}
	return false
}

// Per-frame advancement. Ticks the active session's input/streaming and also
// advances every background session that has an in-flight stream. This is the
// core of concurrent operation: the user can be composing in chat 0 while
// chats 1..N still receive tokens. Returns nothing; state is mutated.
room_tick :: proc(room: ^Room, dt: f64) {
	if room.app_state != .Running { return }
	for i in 0..<len(room.sessions) {
		s := &room.sessions[i]
		if i == room.active {
			// Active session: full update (handled by main for input, but we
			// still drive its streaming here so one code path owns it).
			room_update_streaming(s, dt)
		} else if session_is_busy(s) {
			// Background session: only advance the stream, no input.
			room_update_streaming(s, dt)
		}
	}
}

// Update the streaming state of one session by polling its transport. The
// transport lives on the session (`stream` field). Each poll that yields a
// token is appended to the streaming message; when the transport signals done
// the stream is closed and the session returns to Idle. This is the single
// source of truth for "advance a stream by dt", shared by the active and
// background paths in room_tick — so background chats progress too.
room_update_streaming :: proc(s: ^Session, dt: f64) {
	if !session_is_busy(s) || !s.stream.active { return }
	token, got := s.stream.poll(s.stream.data, dt)
	if got {
		session_stream_token(s, token)
	} else if s.stream.done(s.stream.data) {
		session_end_stream(s)
		s.stream.close(s.stream.data)
		stream_none(&s.stream)
	}
}

// Surface an error into the recoverable Error state.
room_set_error :: proc(room: ^Room, msg: string) {
	if room.err_msg != "" { delete(room.err_msg) }
	room.err_msg, _ = strings.clone(msg, context.allocator)
	attempt_app_transition(room, .Error)
}

room_clear_error :: proc(room: ^Room) {
	if room.err_msg != "" {
		delete(room.err_msg)
		room.err_msg = ""
	}
	attempt_app_transition(room, .Running)
}
