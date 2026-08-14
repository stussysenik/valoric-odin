package chat

// Session lifecycle state machine.
//
// Research principle applied: make illegal states unrepresentable. The old
// Session tracked four independent booleans (sending, stream_active,
// input_active, streaming) that could combine in impossible ways. A single
// enum replaces them, and every transition is validated — you cannot be
// "streaming while idle" because the type does not allow it.
//
// This is the per-session half of the GUI state machine. Every chat the user
// spins up (one of potentially many — see room.odin) carries one of these,
// so any session at any stage is always in exactly one legal state.

// The closed set of session states. The UI renders differently per state and
// input handling is gated on it.
Session_State :: enum i32 {
	// Waiting for the user. Input box visible, send disabled.
	Idle = 0,
	// Input focused / being edited. Send enabled when non-empty.
	Composing = 1,
	// Request dispatched, awaiting the first token. Send disabled, the
	// streaming bubble is allocated but empty.
	Awaiting = 2,
	// Tokens arriving. Send disabled, bubble fills.
	Streaming = 3,
}

// Human-readable tag for logging / debug overlay.
session_state_str :: proc(s: Session_State) -> string {
	switch s {
	case .Idle:      return "idle"
	case .Composing: return "composing"
	case .Awaiting:  return "awaiting"
	case .Streaming: return "streaming"
	}
	return "?"
}

// transition reports whether `from -> to` is a legal edge. Centralizing the
// transition table is what makes the machine auditable: one place to read
// every allowed state change.
session_can_transition :: proc(from, to: Session_State) -> bool {
	switch from {
	case .Idle:
		return to == .Composing
	case .Composing:
		// Stop typing, or submit.
		return to == .Idle || to == .Awaiting
	case .Awaiting:
		// First token arrived, or the request failed/was cancelled before
		// any token (falls back to idle, input restored).
		return to == .Streaming || to == .Idle
	case .Streaming:
		// Terminal: only completion returns to idle. Cancellation while
		// streaming also lands in idle (partial bubble kept).
		return to == .Idle
	}
	return false
}

// attempt_transition moves the session to `to` if the edge is legal. Returns
// true on success. On an illegal edge it is a no-op (fail closed — the app
// never enters an impossible state, the caller decides whether to log it).
attempt_transition :: proc(s: ^Session, to: Session_State) -> bool {
	if !session_can_transition(s.state, to) {
		return false
	}
	s.state = to
	return true
}

// Convenience predicates the UI and input layer read instead of matching the
// enum everywhere.
session_is_busy :: proc(s: ^Session) -> bool {
	return s.state == .Awaiting || s.state == .Streaming
}

session_accepts_input :: proc(s: ^Session) -> bool {
	return s.state == .Idle || s.state == .Composing
}
