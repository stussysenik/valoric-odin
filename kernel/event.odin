package kernel

import "core:strings"

// The recorded event. Integers only — floats are unrepresentable by construction.

// Who wrote the event. Human edit, model proposal, and import commit through the
// same path; only this tag distinguishes them.
Writer :: enum i32 {
	Human = 0,
	Golem = 1,
	Import = 2,
}

writer_as_str :: proc(w: Writer) -> string {
	switch w {
	case .Human:  return "human"
	case .Golem:  return "golem"
	case .Import: return "import"
	}
	return ""
}

// The closed set of event kinds. Mark is the only coalescing break.
Kind :: enum i32 {
	Set = 0,
	MarkOpen = 1,
	MarkClose = 2,
	Remove = 3,
}

kind_as_str :: proc(k: Kind) -> string {
	switch k {
	case .Set:       return "set"
	case .MarkOpen:  return "mark_open"
	case .MarkClose: return "mark_close"
	case .Remove:    return "remove"
	}
	return ""
}

kind_is_mark :: proc(k: Kind) -> bool { return k == .MarkOpen || k == .MarkClose }

// Option<i64>: a value on a `set`, an absence on a `remove`. The map is sorted
// by key (Odin maps iterate sorted), so a payload has exactly one canonical
// spelling.
OptI64 :: struct {
	value: i64,
	ok:    bool,
}

opt_value :: proc(v: i64) -> OptI64 { return OptI64{v, true} }
opt_none  :: proc()       -> OptI64 { return OptI64{} }

// What the event says, addressed to a path.
Payload :: struct {
	path:   string,
	fields: map[string]OptI64,
}

payload_at :: proc(path: string) -> Payload {
	return Payload{path = path, fields = make(map[string]OptI64)}
}

// clone_map returns an owned copy of a field map — Odin maps are reference
// types, so a header copy would alias the underlying map and a mutation would
// leak into the caller's original. Matching Rust's move-consuming builder.
clone_fields :: proc(f: map[string]OptI64) -> map[string]OptI64 {
	c := make(map[string]OptI64, len(f))
	for k, v in f { c[k] = v }
	return c
}

payload_with :: proc(p: Payload, key: string, value: i64) -> Payload {
	pp := p
	fields := clone_fields(pp.fields)
	fields[key] = opt_value(value)
	pp.fields = fields
	return pp
}

payload_absent :: proc(p: Payload, key: string) -> Payload {
	pp := p
	fields := clone_fields(pp.fields)
	fields[key] = opt_none()
	pp.fields = fields
	return pp
}

// The kind law: a `set` carries only values, a `remove` only absences (or an
// empty map — the whole node). Enforced at every boundary that constructs an
// event, so downstream code can trust the shape it reads.
payload_check :: proc(p: ^Payload, kind: Kind) -> (string, bool) {
	switch kind {
	case .Set:
		for k, v in p.fields {
			if !v.ok {
				msg := fmt_set_must_be_integer(k)
				return msg, false
			}
		}
	case .Remove:
		for k, v in p.fields {
			if v.ok {
				msg := fmt_remove_must_be_null(k)
				return msg, false
			}
		}
	case .MarkOpen, .MarkClose:
	}
	return "", true
}

fmt_set_must_be_integer :: proc(key: string) -> string {
	sb: strings.Builder
	strings.builder_init(&sb)
	strings.write_string(&sb, "Field '")
	strings.write_string(&sb, key)
	strings.write_string(&sb, "' must be an integer on a 'set'")
	return builder_to_owned(&sb)
}

fmt_remove_must_be_null :: proc(key: string) -> string {
	sb: strings.Builder
	strings.builder_init(&sb)
	strings.write_string(&sb, "Field '")
	strings.write_string(&sb, key)
	strings.write_string(&sb, "' must be null on a 'remove'")
	return builder_to_owned(&sb)
}

// One recorded fact. `t` is injected wall-clock ms and is never read by the fold.
Event :: struct {
	seq:     u64,
	t:       u64,
	w:       Writer,
	kind:    Kind,
	payload: Payload,
}
