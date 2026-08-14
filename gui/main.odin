package main

import "core:fmt"
import "core:os"
import "core:time"
import rl "rl:raylib"
import r "vo:render"
import c "vo:chat"
import d "vo:ds"

SCREEN_W :: 960
SCREEN_H :: 640

main :: proc() {
	// Initialize the renderer
	renderer, ok := r.create_renderer(r.Target.Native)
	if !ok {
		fmt.println("Failed to create renderer")
		os.exit(1)
	}

	// Initialize window
	if !renderer.init(&renderer, SCREEN_W, SCREEN_H, "Valoric · Odin MVP") {
		fmt.println("Failed to initialize window")
		os.exit(1)
	}
	defer renderer.destroy(&renderer)

	// Initialize chat session
	session: c.Session
	provider := c.provider_local("127.0.0.1", 4640, "/v0/golem")
	c.session_init(&session, provider)
	defer c.session_destroy(&session)

	// Add welcome message
	c.session_add(&session, .System, "Welcome to Valoric Odin. Ask me anything.", 0)

	// Mock response tokens for demonstration
	mock_tokens := []string{
		"Hello! ", "I'm ", "the ", "Valoric ", "AI ", "assistant. ",
		"I ", "can ", "help ", "you ", "build ", "applications, ",
		"answer ", "questions, ", "and ", "assist ", "with ", "coding.\n\n",
		"The ", "system ", "is ", "built ", "with:\n",
		"• ", "Odin ", "kernel ", "(event ", "log "+ " "+ "fold)\n",
		"• ", "Raylib ", "rendering ", "(Metal ", "on ", "macOS)\n",
		"• ", "WebGPU "+ " "+ "& ", "WASM ", "targets ", "(stub)\n",
		"• ", "Streaming ", "SSE ", "chat\n\n",
		"Type ", "below ", "to ", "begin.",
	}

	mock: c.MockStream
	c.mock_stream_init(&mock, mock_tokens)

	// Main loop
	prev_time := renderer.get_time(&renderer)
	accum_time: f64 = 0

	for !renderer.should_close(&renderer) {
		dt := renderer.get_dt(&renderer)
		t := renderer.get_time(&renderer)
		accum_time += f64(dt)

		// Poll events
		renderer.poll_events(&renderer)

		// Handle input
		handle_input(&session, &renderer, dt)

		// Update streaming
		if session.sending && session.stream_active {
			token, got := c.mock_stream_poll(&mock, f64(dt))
			if got {
				c.session_stream_token(&session, token)
			} else if c.mock_stream_done(&mock) {
				c.session_end_stream(&session)
				session.sending = false
			}
		}

		// Scroll with mouse wheel
		w := renderer.wheel(&renderer)
		if w != 0 {
			session.scroll -= w * 30
			if session.scroll < 0 { session.scroll = 0 }
		}

		// Begin drawing
		rl.BeginDrawing()

		// Draw the chat UI
		c.draw_session(&session, SCREEN_W, SCREEN_H, t)

		// Present
		renderer.present(&renderer)
	}
}

// Handle keyboard and mouse input
handle_input :: proc(s: ^c.Session, r: ^r.Renderer, dt: f32) {
	// Text input - simplified for MVP
	// TODO: Add proper text input with rune-to-string conversion
	_ = r.get_char(r)

	// Handle special keys
	key: rl.KeyboardKey = rl.KeyboardKey(r.get_key(r))
	if key == .ENTER {
		if !s.sending {
			t := u64(r.get_time(r) * 1000)
			c.session_submit(s, t)
			mock_tokens := []string{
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
			mock: c.MockStream
			c.mock_stream_init(&mock, mock_tokens)
			c.session_begin_stream(s, t + 1)
		}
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

	// Mouse click on send button (simplified - just check for clicks)
	if r.mouse_down(r) {
		mx, my := r.mouse_pos(r)
		// Check if click is in input area
		input_y := f32(SCREEN_H - 40 - 8 - 8)
		if f32(my) > input_y && f32(my) < input_y + 40 {
			// Check if in send button area
			btn_x := f32(SCREEN_W - 24 - 52 - 8)
			if f32(mx) > btn_x && f32(mx) < btn_x + 52 {
				if !s.sending {
					t := u64(r.get_time(r) * 1000)
					c.session_submit(s, t)
				}
			}
		}
	}
}
