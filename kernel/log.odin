package kernel

// The append-only log. `append` is the only write.

// A log of events. Sequence numbers are assigned here, so a dense monotonic
// `seq` is a property of the structure rather than a caller's discipline.
Log :: struct {
	events: [dynamic]Event,
}

log_init :: proc(l: ^Log) {
	l.events = nil
}

// Record an event. Returns its `seq`. There is no other write.
log_append :: proc(l: ^Log, t: u64, w: Writer, kind: Kind, payload: Payload) -> u64 {
	seq := u64(len(l.events))
	append(&l.events, Event{seq = seq, t = t, w = w, kind = kind, payload = payload})
	return seq
}

log_events :: proc(l: ^Log) -> []Event {
	return l.events[:]
}

log_len :: proc(l: ^Log) -> int {
	return len(l.events)
}

log_is_empty :: proc(l: ^Log) -> bool {
	return len(l.events) == 0
}
