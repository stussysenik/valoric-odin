package chat

import "core:fmt"
import "core:strings"

// A chat message. Integers for timestamps, no floats.
Message :: struct {
	id:        u64,
	role:      Role,
	content:   string,
	t:         u64, // wall-clock ms
	streaming: bool,
}

Role :: enum i32 {
	Human = 0,
	Golem = 1,
	System = 2,
}

role_as_str :: proc(r: Role) -> string {
	switch r {
	case .Human:  return "human"
	case .Golem:  return "golem"
	case .System: return "system"
	}
	return ""
}

message_init :: proc(id: u64, role: Role, t: u64) -> Message {
	return Message{id = id, role = role, content = "", t = t}
}

message_append :: proc(m: ^Message, text: string) {
	m.content = strings.concatenate([]string{m.content, text})
}

message_text :: proc(m: ^Message) -> string {
	return m.content
}

message_clear :: proc(m: ^Message) {
	m.content = ""
}
