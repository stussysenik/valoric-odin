package kernel

import "core:strings"

// Reversible operations. `coalesce` groups the event log into named ops,
// `apply_op` mutates state by a forward patch, and `invert` produces the undo.

// A named reversible operation. `fwd` applies it, `inv` undoes it; both are
// path → field → value, where an absent field (ok=false) means "remove".
Op :: struct {
	id:   string,
	name: string,
	fwd:  map[string]map[string]OptI64,
	inv:  map[string]map[string]OptI64,
	from: u64,
	to:   u64,
}

// ---- JSON ---------------------------------------------------------------

// opt_json: a Some(v) is an Int, a None is a Null — the canonical spelling
// of an optional integer in a patch.
opt_json :: proc(v: OptI64) -> Json {
	if v.ok { return int_json(v.value) }
	return nil_json()
}

// Build the Json an op is hashed from (id present, then overwritten with "").
op_to_json_for_hashing :: proc(op: ^Op) -> Json {
	m := make(map[string]Json)
	m["name"] = string_json(op.name)
	m["from"] = int_json(i64(op.from))
	m["to"]   = int_json(i64(op.to))
	m["id"]   = string_json(op.id)

	fwd_map := make(map[string]Json)
	for path, fields in op.fwd {
		fm := make(map[string]Json)
		for k, v in fields { fm[k] = opt_json(v) }
		fwd_map[path] = object_json(fm)
	}
	m["fwd"] = object_json(fwd_map)

	inv_map := make(map[string]Json)
	for path, fields in op.inv {
		fm := make(map[string]Json)
		for k, v in fields { fm[k] = opt_json(v) }
		inv_map[path] = object_json(fm)
	}
	m["inv"] = object_json(inv_map)

	return object_json(m)
}

// Stable SHA-256 of an op — id is hashed as "" so the hash is content-only.
op_hash :: proc(op: ^Op) -> string {
	j := op_to_json_for_hashing(op)
	j.object["id"] = string_json("")
	return sha256(transmute([]u8)serialize(j))
}

// Parse a path→fields patch (values are Int or Null) out of a Json object.
parse_patch_map :: proc(val: Json) -> (map[string]map[string]OptI64, string) {
	if val.tag != .Object { return nil, "Expected patch to be an object" }
	res := make(map[string]map[string]OptI64)
	for path, fields_val in val.object {
		if fields_val.tag != .Object { return nil, "Expected patch fields to be an object" }
		path_fields := make(map[string]OptI64)
		for k, v in fields_val.object {
			switch v.tag {
			case .Int:    path_fields[k] = opt_value(v.integer)
			case .Null:   path_fields[k] = opt_none()
			case .Bool, .String, .Array, .Object:
				return nil, "Expected field value to be integer or null"
			}
		}
		res[path] = path_fields
	}
	return res, ""
}

// Parse an Op from its Json representation.
op_from_json :: proc(j: Json) -> (Op, string) {
	if j.tag != .Object { return Op{}, "Expected op to be an object" }
	m := j.object

	id := ""
	if v, ok := m["id"]; ok && v.tag == .String { id = v.str }

	name_v, name_ok := m["name"]
	if !name_ok || name_v.tag != .String { return Op{}, "Missing or invalid 'name'" }
	name := name_v.str

	from_v, from_ok := m["from"]
	if !from_ok || from_v.tag != .Int { return Op{}, "Missing or invalid 'from'" }
	from := u64(from_v.integer)

	to_v, to_ok := m["to"]
	if !to_ok || to_v.tag != .Int { return Op{}, "Missing or invalid 'to'" }
	to := u64(to_v.integer)

	fwd_v, fwd_ok := m["fwd"]
	if !fwd_ok { return Op{}, "Missing 'fwd'" }
	fwd, fwd_err := parse_patch_map(fwd_v)
	if fwd_err != "" { return Op{}, fwd_err }

	inv_v, inv_ok := m["inv"]
	if !inv_ok { return Op{}, "Missing 'inv'" }
	inv, inv_err := parse_patch_map(inv_v)
	if inv_err != "" { return Op{}, inv_err }

	return Op{id = id, name = name, fwd = fwd, inv = inv, from = from, to = to}, ""
}

// ---- invert / apply -----------------------------------------------------

// clone_patch: owned deep copy of a path→fields patch (Odin map headers alias).
clone_patch :: proc(p: map[string]map[string]OptI64) -> map[string]map[string]OptI64 {
	c := make(map[string]map[string]OptI64, len(p))
	for path, fields in p {
		fc := make(map[string]OptI64, len(fields))
		for k, v in fields { fc[k] = v }
		c[path] = fc
	}
	return c
}

// Invert an op: swap fwd/inv, prepend "undo:" to the name, re-hash the id.
invert_op :: proc(op: ^Op) -> Op {
	inv := Op{
		id   = "",
		name = strings.concatenate([]string{"undo:", op.name}),
		fwd  = clone_patch(op.inv),
		inv  = clone_patch(op.fwd),
		from = op.from,
		to   = op.to,
	}
	inv.id = op_hash(&inv)
	return inv
}

// Apply a forward patch to a state, returning the new state. A None field is
// removed; an emptied node is removed. Untouched nodes are shared (CoW).
apply_op :: proc(state: ^State, op: ^Op) -> State {
	nodes := make(map[string]map[string]i64, len(state.nodes))
	for k, v in state.nodes { nodes[k] = v }
	next := State{nodes = nodes}

	for path, fields in op.fwd {
		node, _ := get_node_cow(&next, path)
		for k, v in fields {
			if v.ok { node[k] = v.value } else { delete_key(&node, k) }
		}
		if len(node) == 0 { delete_key(&next.nodes, path) } else { next.nodes[path] = node }
	}
	return next
}

// ---- coalesce -----------------------------------------------------------

// A half-open index range into the events slice.
group_range :: struct {
	start: int,
	count: int,
}

// Coalesce a log of events into named reversible operations.
//
// Same writer + same path + gap < 12ms coalesce into one op. A MarkOpen starts
// a gesture group; everything through its MarkClose is one op. Forward and
// inverse patches are computed against the running state from genesis.
coalesce :: proc(events: []Event) -> [dynamic]Op {
	ops: [dynamic]Op
	if len(events) == 0 { return ops }

	groups: [dynamic]group_range
	state := state_default()

	cur_start := 0
	cur_count := 0
	in_gesture := false

	for event, index in events {
		if cur_count == 0 {
			in_gesture = event.kind == .MarkOpen
			cur_start = index
			cur_count = 1
			continue
		}

		prev := events[cur_start + cur_count - 1]
		close := false

		if in_gesture {
			if event.kind == .MarkClose {
				cur_count += 1
				append(&groups, group_range{cur_start, cur_count})
				cur_count = 0
				in_gesture = false
				continue
			}
		} else {
			gap: u64
			if event.t > prev.t { gap = event.t - prev.t }
			if event.kind == .MarkOpen || event.w != prev.w ||
				event.payload.path != prev.payload.path || gap >= 12 {
				close = true
			}
		}

		if close {
			append(&groups, group_range{cur_start, cur_count})
			cur_start = index
			cur_count = 1
			in_gesture = event.kind == .MarkOpen
		} else {
			cur_count += 1
		}
	}
	if cur_count > 0 { append(&groups, group_range{cur_start, cur_count}) }

	for r in groups {
		group := events[r.start : r.start + r.count]
		first := group[0]

		name: string
		switch first.kind {
		case .MarkOpen, .MarkClose: name = strings.concatenate([]string{"gesture:", first.payload.path})
		case .Set:                  name = strings.concatenate([]string{"set:", first.payload.path})
		case .Remove:               name = strings.concatenate([]string{"remove:", first.payload.path})
		}

		// Collect every field this group touches (path → set of field keys).
		modified := make(map[string]map[string]bool)
		for e in group {
			switch e.kind {
			case .Set:
				fset := modified[e.payload.path]
				if fset == nil { fset = make(map[string]bool); modified[e.payload.path] = fset }
				for k, _ in e.payload.fields { fset[k] = true }
			case .Remove:
				fset := modified[e.payload.path]
				if fset == nil { fset = make(map[string]bool); modified[e.payload.path] = fset }
				if len(e.payload.fields) == 0 {
					if node, ok := state_node(&state, e.payload.path); ok {
						for k, _ in node { fset[k] = true }
					}
				} else {
					for k, _ in e.payload.fields { fset[k] = true }
				}
			case .MarkOpen, .MarkClose:
			}
		}

		// Inverse patch: each modified field's value before this group.
		inv := make(map[string]map[string]OptI64)
		for path, fieldset in modified {
			path_inv := make(map[string]OptI64)
			for field, _ in fieldset {
				if v, ok := state_field(&state, path, field); ok {
					path_inv[field] = opt_value(v)
				} else {
					path_inv[field] = opt_none()
				}
			}
			inv[path] = path_inv
		}

		// Apply the group's mutations to the running state.
		for e in group {
			switch e.kind {
			case .Set:
				node, _ := get_node_cow(&state, e.payload.path)
				for k, v in e.payload.fields {
					if v.ok { node[k] = v.value }
				}
				state.nodes[e.payload.path] = node
			case .Remove:
				if len(e.payload.fields) == 0 {
					delete_key(&state.nodes, e.payload.path)
				} else {
					node, ok := state_node(&state, e.payload.path)
					if !ok { continue }
					n := clone_node_fields(node)
					for k, _ in e.payload.fields { delete_key(&n, k) }
					if len(n) == 0 {
						delete_key(&state.nodes, e.payload.path)
					} else {
						state.nodes[e.payload.path] = n
					}
				}
			case .MarkOpen, .MarkClose:
			}
		}

		// Forward patch: each modified field's value after this group.
		fwd := make(map[string]map[string]OptI64)
		for path, fieldset in modified {
			path_fwd := make(map[string]OptI64)
			for field, _ in fieldset {
				if v, ok := state_field(&state, path, field); ok {
					path_fwd[field] = opt_value(v)
				} else {
					path_fwd[field] = opt_none()
				}
			}
			fwd[path] = path_fwd
		}

		op := Op{
			id   = "",
			name = name,
			fwd  = fwd,
			inv  = inv,
			from = u64(r.start),
			to   = u64(r.start + r.count - 1),
		}
		op.id = op_hash(&op)
		append(&ops, op)
	}

	return ops
}
