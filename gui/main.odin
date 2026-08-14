package main

import "core:fmt"
import "core:os"
import rl "rl:raylib"
import r "vo:render"
import c "vo:chat"
import d "vo:ds"

SCREEN_W :: 960
SCREEN_H :: 640

main :: proc() {
	renderer, ok := r.create_renderer(r.Target.Native)
	if !ok {
		fmt.println("Failed to create renderer")
		os.exit(1)
	}
	if !renderer.init(&renderer, SCREEN_W, SCREEN_H, "Valoric · Odin") {
		fmt.println("Failed to initialize window")
		os.exit(1)
	}
	defer renderer.destroy(&renderer)

	// The Room owns all chat sessions and the app-level lifecycle state.
	provider := c.provider_local("127.0.0.1", 4640, "/v0/golem")
	room: c.Room
	c.room_init(&room, provider)
	defer c.room_destroy(&room)

	// Welcome message in the first session.
	{
		s := c.room_active(&room)
		c.session_add(s, .System, "Welcome to Valoric. Enter: send · T: new chat · 1-9: switch · W: close · Tab: cycle.", 0)
	}

	// Main loop.
	for !renderer.should_close(&renderer) {
		dt := renderer.get_dt(&renderer)
		t := renderer.get_time(&renderer)
		renderer.poll_events(&renderer)

		handle_input(&room, &renderer)

		// Advance every session's stream (active + background) by dt.
		c.room_tick(&room, f64(dt))

		w := renderer.wheel(&renderer)
		if w != 0 {
			s := c.room_active(&room)
			s.scroll -= w * 30
			if s.scroll < 0 { s.scroll = 0 }
		}

		rl.BeginDrawing()
		c.draw_room(&room, SCREEN_W, SCREEN_H, f64(t))
		renderer.present(&renderer)
	}
}

// Demo reply tokens. A real transport (net/) would replace these with
// streamed bytes from the provider. Package-level so the slice backing lives
// in static storage, not the stack frame of a call.
_reply_tokens := []string{
	"That's ", "a ", "great ", "question! ", "Let ", "me ", "think ",
	"about ", "this...\n\n", "Based ", "on ", "what ", "you've ", "asked, ",
	"I'd ", "suggest ", "exploring ", "the ", "Valoric ", "documentation ",
	"for ", "more ", "details.\n\n",
	"The ", "system ", "architecture ", "is ", "built ", "around:\n",
	"1. ", "An ", "append-only ", "event ", "log\n",
	"2. ", "A ", "pure ", "fold ", "function\n",
	"3. ", "Reversible ", "operations\n",
	"4. ", "Multiple ", "rendering ", "targets\n",
}

// Submit the active session's input and open a (mock) reply stream. Each
// session owns its stream, so this is safe to call while other sessions are
// still streaming.
_submit_active :: proc(room: ^c.Room, r: ^r.Renderer) {
	s := c.room_active(room)
	if c.session_is_busy(s) { return }
	if len(s.input) == 0 { return }
	t := u64(r.get_time(r) * 1000)
	c.session_submit(s, t)

	// The transport seam: real SSE-over-TCP for a configured provider, the
	// offline mock for the local demo. The session, state machine, and room
	// are identical either way — only the bytes' origin differs.
	if s.provider.api_key != "" || (s.provider.host != "127.0.0.1" && s.provider.host != "localhost") {
		c.stream_open_net(&s.stream, s.provider, s.messages[:])
	} else {
		c.stream_open_mock(&s.stream, _reply_tokens)
	}
	c.session_begin_stream(s, t + 1)
}

// Handle keyboard and mouse input against the Room.
handle_input :: proc(room: ^c.Room, r: ^r.Renderer) {
	// Text input - simplified for MVP (rune-to-string pending).
	_ = r.get_char(r)

	key: rl.KeyboardKey = rl.KeyboardKey(r.get_key(r))

	// Session management keys (work regardless of per-session state).
	// if-chains, not a switch: we match a few keys and ignore the rest.
	if key == .T {
		// Spawn a new chat (new agent conversation).
		c.room_spawn(room, c.room_active(room).provider)
	} else if key == .TAB {
		c.room_next(room)
	} else if key == .W {
		c.room_close(room, room.active)
	} else if key >= .ONE && key <= .NINE {
		idx := int(key) - int(rl.KeyboardKey.ONE)
		c.room_switch(room, idx)
	}

	// Per-session input keys operate on the active session.
	s := c.room_active(room)

	if key == .ENTER {
		_submit_active(room, r)
	} else if key == .BACKSPACE {
		c.input_backspace(s)
	} else if key == .DELETE {
		c.input_delete(s)
	} else if key == .LEFT {
		c.input_left(s)
	} else if key == .RIGHT {
		c.input_right(s)
	} else if key == .HOME {
		c.input_home(s)
	} else if key == .END {
		c.input_end(s)
	} else if key == .ESCAPE {
		s.input = ""
		s.cursor = 0
	}

	// Mouse click on the send button.
	if r.mouse_down(r) {
		mx, my := r.mouse_pos(r)
		input_y := f32(SCREEN_H - 40 - 8 - 8)
		if f32(my) > input_y && f32(my) < input_y + 40 {
			btn_x := f32(SCREEN_W - 24 - 52 - 8)
			if f32(mx) > btn_x && f32(mx) < btn_x + 52 {
				_submit_active(room, r)
			}
		}
	}
}
