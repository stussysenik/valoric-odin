package kernel

import "core:strings"

// The pure fold. Reads seq, w, kind, and payload — never t.

// The folded document: path → sorted fields. Odin maps iterate in sorted
// key order, so one state has exactly one rendering.
//
// Copy-on-write: maps are reference types (a header copy aliases the underlying
// map), so every writer clones a node's field map before mutating it. Untouched
// nodes are shared between a state and its derivative — the same structural-
// sharing property Rust gets from Rc::make_mut, done explicitly.
State :: struct {
	nodes: map[string]map[string]i64,
}

state_init :: proc(s: ^State) {
	s.nodes = make(map[string]map[string]i64)
}

state_default :: proc() -> State {
	return State{nodes = make(map[string]map[string]i64)}
}

state_node :: proc(s: ^State, path: string) -> (map[string]i64, bool) {
	n, ok := s.nodes[path]
	return n, ok
}

state_field :: proc(s: ^State, path: string, key: string) -> (i64, bool) {
	n, ok := s.nodes[path]
	if !ok { return 0, false }
	v, vok := n[key]
	return v, vok
}

state_len :: proc(s: ^State) -> int {
	return len(s.nodes)
}

state_is_empty :: proc(s: ^State) -> bool {
	return len(s.nodes) == 0
}

// clone_node_fields: owned copy of one node's field map (CoW helper).
clone_node_fields :: proc(n: map[string]i64) -> map[string]i64 {
	c := make(map[string]i64, len(n))
	for k, v in n { c[k] = v }
	return c
}

// get_node_cow returns an EXCLUSIVELY-OWNED copy of the node at path, cloning
// only when the node exists (so a write never aliases a shared map). A missing
// node yields a fresh empty map the caller can populate.
get_node_cow :: proc(s: ^State, path: string) -> (map[string]i64, bool) {
	n, ok := s.nodes[path]
	if !ok { return make(map[string]i64), false }
	return clone_node_fields(n), true
}

// ---- JSON round-trip ----------------------------------------------------

state_to_json :: proc(s: ^State) -> Json {
	root := make(map[string]Json)
	for path, fields in s.nodes {
		fm := make(map[string]Json)
		for k, v in fields { fm[k] = int_json(v) }
		root[path] = object_json(fm)
	}
	return object_json(root)
}

state_from_json :: proc(j: Json) -> (State, string) {
	m := j.object
	nodes := make(map[string]map[string]i64)
	for path, val in m {
		fm := val.object
		fields := make(map[string]i64)
		for k, v in fm {
			if v.tag != .Int { return State{}, fmt_expected_int_field(path, k) }
			fields[k] = v.integer
		}
		nodes[path] = fields
	}
	return State{nodes = nodes}, ""
}

fmt_expected_int_field :: proc(path: string, k: string) -> string {
	sb: strings.Builder
	strings.builder_init(&sb)
	strings.write_string(&sb, "Expected field value to be integer at ")
	strings.write_string(&sb, path)
	strings.write_string(&sb, ".")
	strings.write_string(&sb, k)
	return builder_to_owned(&sb)
}

// ---- fold ---------------------------------------------------------------

// Replay a log from genesis. Pure: same events in, same state out, always.
fold :: proc(events: []Event) -> State {
	state := state_default()
	for i in 0..<len(events) { apply_event(&state, events[i]) }
	return state
}

// Incremental fold: apply events on top of prev, sharing untouched nodes.
fold_from :: proc(prev: ^State, events: []Event) -> State {
	// shallow-copy the outer map header then deep-clone only the nodes that
	// apply_event will write — CoW happens per-node inside apply_event.
	nodes := make(map[string]map[string]i64, len(prev.nodes))
	for k, v in prev.nodes { nodes[k] = v }
	state := State{nodes = nodes}
	for i in 0..<len(events) { apply_event(&state, events[i]) }
	return state
}

// One event, applied copy-on-write. The only writer of node maps.
apply_event :: proc(state: ^State, event: Event) {
	switch event.kind {
	case .Set:
		// An empty-value set materializes nothing (see fold.rs comment).
		has_value := false
		for _, v in event.payload.fields {
			if v.ok { has_value = true; break }
		}
		if !has_value { return }
		node, _ := get_node_cow(state, event.payload.path)
		for k, v in event.payload.fields {
			if v.ok { node[k] = v.value }
		}
		state.nodes[event.payload.path] = node

	case .Remove:
		node, ok := state.nodes[event.payload.path]
		if !ok { return }
		if len(event.payload.fields) == 0 {
			delete_key(&state.nodes, event.payload.path)
			return
		}
		n := clone_node_fields(node)
		for k, _ in event.payload.fields { delete_key(&n, k) }
		if len(n) == 0 {
			delete_key(&state.nodes, event.payload.path)
		} else {
			state.nodes[event.payload.path] = n
		}

	case .MarkOpen, .MarkClose:
		// Gesture boundaries carry no state.
	}
}
