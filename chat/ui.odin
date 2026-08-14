package chat

import rl "rl:raylib"
import d "vo:ds"
import "core:strings"


// Helper: convert string to cstring using a static buffer (MVP: not thread-safe)
to_cstring :: proc(s: string) -> cstring {
	buf: [1024]u8
	n := min(len(s), len(buf)-1)
	copy(buf[:], s)
	buf[n] = 0
	return cstring(&buf[0])
}

// Layout constants for the chat UI
CHAT_PADDING     :: 24
BUBBLE_PAD_X     :: 16
BUBBLE_PAD_Y     :: 10
BUBBLE_RADIUS    :: 8
BUBBLE_MAX_W     :: 520
INPUT_HEIGHT     :: 40
INPUT_RADIUS     :: 8
FONT_SIZE        :: 16
LINE_HEIGHT      :: 22
MSG_GAP          :: 12
HEADER_H         :: 48
FOOTER_H         :: 8

// Color scheme from tokens + derived (rl.Color is distinct [4]u8)
Color_Bg          :: rl.Color{0x0E, 0x0E, 0x10, 0xFF}
Color_Surface     :: rl.Color{0x17, 0x17, 0x1C, 0xFF}
Color_Accent      :: rl.Color{0x5C, 0x7C, 0xFF, 0xFF}
Color_Text        :: rl.Color{0xE8, 0xE8, 0xEC, 0xFF}
Color_TextDim     :: rl.Color{0x88, 0x88, 0x99, 0xFF}
Color_BubbleHuman :: rl.Color{0x2A, 0x2A, 0x35, 0xFF}
Color_BubbleGolem :: rl.Color{0x1A, 0x1A, 0x22, 0xFF}
Color_InputBg     :: rl.Color{0x1E, 0x1E, 0x26, 0xFF}
Color_InputBorder :: rl.Color{0x33, 0x33, 0x44, 0xFF}
Color_AccentSoft  :: rl.Color{0x4A, 0x5A, 0x9F, 0xFF}

// Helper to convert u32 hex to rl.Color
u32_to_color :: proc(hex: u32) -> rl.Color {
	r := u8((hex >> 16) & 0xFF)
	g := u8((hex >> 8) & 0xFF)
	b := u8(hex & 0xFF)
	return rl.Color{r, g, b, 0xFF}
}

// Measure wrapped text height for a message bubble
measure_bubble :: proc(text: string, max_w: f32) -> (w: f32, h: f32) {
	if text == "" { return 0, 0 }
	tw := rl.MeasureText(to_cstring(text), FONT_SIZE)
	chars_per_line := int(max_w / f32(FONT_SIZE) * 1.7)
	if chars_per_line < 10 { chars_per_line = 10 }
	lines := 1
	pos := 0
	line_start := 0
	for pos < len(text) {
		if pos - line_start >= chars_per_line {
			last := pos
			for last > line_start && text[last] != ' ' { last -= 1 }
			if last == line_start { last = pos }
			lines += 1
			line_start = last
			for line_start < len(text) && text[line_start] == ' ' { line_start += 1 }
			pos = line_start
		} else {
			pos += 1
		}
	}
	w = f32(tw)
	h = f32(LINE_HEIGHT * lines)
	return w, h
}

// Draw a rounded rectangle
draw_rounded :: proc(x, y, w, h, radius: f32, color: rl.Color) {
	r := rl.Rectangle{x = x, y = y, width = w, height = h}
	rl.DrawRectangleRounded(r, radius, 8, color)
}

// Draw the full chat UI
draw_session :: proc(s: ^Session, screen_w, screen_h: i32, t: f64) {
	w := f32(screen_w)
	h := f32(screen_h)

	// Background
	rl.ClearBackground(Color_Bg)

	// Header bar
	rl.DrawRectangle(0, 0, screen_w, HEADER_H, Color_Surface)
	rl.DrawRectangle(0, HEADER_H - 1, screen_w, 1, Color_InputBorder)

	// Header title
	title := "Valoric · Odin"
	rl.DrawText(to_cstring(title), CHAT_PADDING, (HEADER_H - FONT_SIZE)/2, FONT_SIZE, Color_Text)

	// Model label on right
	if s.provider.model != "" {
		label := s.provider.model
		mw := rl.MeasureText(to_cstring(label), FONT_SIZE)
		rl.DrawText(to_cstring(label), screen_w - mw - CHAT_PADDING, (HEADER_H - FONT_SIZE)/2, FONT_SIZE, Color_TextDim)
	}

	// Kernel-derived counters, centered. These come from fold(kernel_log), not
	// from the messages array — the header is proof the kernel is the source of
	// truth for these numbers, not decorative.
	{
		stats := strings.concatenate([]string{
			"human: ", fmt_d(int(session_human_count(s))),
			"  ·  golem: ", fmt_d(int(session_golem_tokens(s))),
		})
		sw := rl.MeasureText(to_cstring(stats), FONT_SIZE)
		rl.DrawText(to_cstring(stats), (screen_w - sw)/2, (HEADER_H - FONT_SIZE)/2, FONT_SIZE, Color_TextDim)
	}

	// Chat area
	chat_y := f32(HEADER_H)
	chat_h := h - f32(HEADER_H) - f32(INPUT_HEIGHT) - 2*FOOTER_H - 16
	chat_x := f32(CHAT_PADDING)

	// Draw messages with scrolling
	draw_y := chat_y + 8 - s.scroll

	for i in 0..<len(s.messages) {
		msg := &s.messages[i]
		text := message_text(msg)
		if text == "" && !msg.streaming { continue }

		is_human := msg.role == .Human
		bubble_color := is_human ? Color_BubbleHuman : Color_BubbleGolem
		text_color := Color_Text

		// Measure
		max_bubble_w := w * 0.7
		if max_bubble_w > BUBBLE_MAX_W { max_bubble_w = BUBBLE_MAX_W }
		bw, th := measure_bubble(text, max_bubble_w - 2*BUBBLE_PAD_X)
		bw += 2 * BUBBLE_PAD_X
		if bw < 20 { bw = 20 }
		bh := th + 2*BUBBLE_PAD_Y

		// Position
		bx := is_human ? w - bw - f32(CHAT_PADDING) : chat_x
		by := draw_y

		// Only draw if visible
		if by + bh > chat_y && by < chat_y + chat_h {
			// Bubble background
			draw_rounded(bx, by, bw, bh, BUBBLE_RADIUS, bubble_color)

			// Streaming indicator (typing dots)
			if msg.streaming {
				dot_phase := i32(t * 3)
				dots := dot_phase % 4
				indicator: string
				switch dots {
				case 0: indicator = "●"
				case 1: indicator = "● ●"
				case 2: indicator = "● ● ●"
				case 3: indicator = "● ● ● ●"
				}
				rl.DrawText(to_cstring(indicator), i32(bx) + 4, i32(by) + i32(bh) - 4, 8, Color_Accent)
			}

			// Text content
			rl.DrawText(to_cstring(text), i32(bx) + BUBBLE_PAD_X, i32(by) + BUBBLE_PAD_Y, FONT_SIZE, text_color)

			// Timestamp
			ts := fmt_t(msg.t)
			tw := rl.MeasureText(to_cstring(ts), 10)
			rl.DrawText(to_cstring(ts), i32(bx) + i32(bw) - tw - 4, i32(by) + i32(bh) - 12, 10, Color_TextDim)
		}

		draw_y += bh + MSG_GAP
	}

	// Update scroll bounds
	s.total_height = draw_y - chat_y
	s.max_scroll = s.total_height - chat_h
	if s.max_scroll < 0 { s.max_scroll = 0 }
	if s.scroll > s.max_scroll { s.scroll = s.max_scroll }
	if s.scroll < 0 { s.scroll = 0 }

	// Scrollbar
	if s.max_scroll > 0 {
		bar_h := chat_h * (chat_h / s.total_height)
		if bar_h < 20 { bar_h = 20 }
		bar_y := chat_y + (s.scroll / s.max_scroll) * (chat_h - bar_h)
		rl.DrawRectangle(screen_w - 6, i32(bar_y), 4, i32(bar_h), Color_InputBorder)
	}

	// Input area
	input_y := h - f32(INPUT_HEIGHT) - FOOTER_H - 8
	rl.DrawRectangle(0, i32(input_y) - 8, screen_w, 1, Color_InputBorder)

	// Input background
	ix := f32(CHAT_PADDING)
	iw := w - 2*f32(CHAT_PADDING) - 60
	draw_rounded(ix, input_y, iw, f32(INPUT_HEIGHT), INPUT_RADIUS, Color_InputBg)
	// Draw input border
	rl.DrawRectangleRoundedLines(rl.Rectangle{x = ix, y = input_y, width = iw, height = f32(INPUT_HEIGHT)}, INPUT_RADIUS, 8, Color_Accent)

	// Input text
	input_txt := input_text(s)
	rl.DrawText(to_cstring(input_txt), i32(ix) + 12, i32(input_y) + (i32(INPUT_HEIGHT) - FONT_SIZE)/2, FONT_SIZE, Color_Text)

	// Cursor blink
	cursor_t := i32(t * 2)
	if session_accepts_input(s) && cursor_t % 2 == 0 {
		// Approximate cursor position
		if s.cursor > 0 && s.cursor <= len(input_txt) {
			prefix := input_txt[:s.cursor]
			cx := rl.MeasureText(to_cstring(prefix), FONT_SIZE)
			rl.DrawRectangle(i32(ix) + 12 + cx, i32(input_y) + 10, 2, 20, Color_Accent)
		} else {
			rl.DrawRectangle(i32(ix) + 12, i32(input_y) + 10, 2, 20, Color_Accent)
		}
	}

	// Send button
	btn_x := ix + iw + 8
	btn_y := input_y
	btn_w := f32(52)
	btn_h := f32(INPUT_HEIGHT)
	if !session_is_busy(s) {
		draw_rounded(btn_x, btn_y, btn_w, btn_h, INPUT_RADIUS, Color_Accent)
		rl.DrawText("Send", i32(btn_x) + 8, i32(btn_y) + (i32(INPUT_HEIGHT) - FONT_SIZE)/2, FONT_SIZE, Color_Text)
	} else {
		draw_rounded(btn_x, btn_y, btn_w, btn_h, INPUT_RADIUS, Color_AccentSoft)
		rl.DrawText("...", i32(btn_x) + 18, i32(btn_y) + (i32(INPUT_HEIGHT) - FONT_SIZE)/2, FONT_SIZE, Color_Text)
	}
}

// Format milliseconds timestamp to HH:MM
fmt_t :: proc(ms: u64) -> string {
	secs := int(ms / 1000)
	h := secs / 3600
	m := (secs % 3600) / 60
	s := secs % 60
	if h > 0 {
		return strings.concatenate([]string{fmt_ss(h), ":", pad2(m), ":", pad2(s)})
	}
	return strings.concatenate([]string{pad2(m), ":", pad2(s)})
}

fmt_ss :: proc(n: int) -> string {
	if n < 10 { return strings.concatenate([]string{"0", fmt_d(n)}) }
	return fmt_d(n)
}

pad2 :: proc(n: int) -> string {
	if n < 10 { return strings.concatenate([]string{"0", fmt_d(n)}) }
	return fmt_d(n)
}

fmt_d :: proc(n: int) -> string {
	if n == 0 { return "0" }
	m := n
	neg := m < 0
	if neg { m = -m }
	buf: [20]u8
	pos := len(buf)
	for m > 0 {
		pos -= 1
		buf[pos] = u8('0' + m % 10)
		m /= 10
	}
	if neg {
		pos -= 1
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

// ---- Room rendering --------------------------------------------------------

TAB_BAR_H :: 48   // matches HEADER_H: the tab bar replaces the header
TAB_PAD_X :: 12
TAB_GAP :: 4

// Draw the whole room: session tab bar over the active chat, plus overlays for
// the app-level state (error banner, background-activity indicator).
draw_room :: proc(room: ^Room, screen_w, screen_h: i32, t: f64) {
	if room.app_state == .Error {
		rl.ClearBackground(Color_Bg)
		msg := room.err_msg
		if msg == "" { msg = "An error occurred." }
		tw := rl.MeasureText(to_cstring(msg), FONT_SIZE)
		rl.DrawText(to_cstring(msg), (screen_w - tw)/2, screen_h/2, FONT_SIZE, Color_Text)
		hint := "Press T to open a new chat."
		hw := rl.MeasureText(to_cstring(hint), FONT_SIZE)
		rl.DrawText(to_cstring(hint), (screen_w - hw)/2, screen_h/2 + 28, FONT_SIZE, Color_TextDim)
		return
	}

	draw_session(room_active(room), screen_w, screen_h, t)

	// Tab bar replaces the header (same height), drawn on top.
	rl.DrawRectangle(0, 0, screen_w, TAB_BAR_H, Color_Surface)
	rl.DrawRectangle(0, TAB_BAR_H - 1, screen_w, 1, Color_InputBorder)

	tx := i32(TAB_PAD_X)
	for i in 0..<len(room.sessions) {
		s := &room.sessions[i]
		label := tab_label(s, i)
		lw := rl.MeasureText(to_cstring(label), FONT_SIZE)
		tw := lw + 2*TAB_PAD_X
		if i == room.active {
			draw_rounded(f32(tx), 4, f32(tw), f32(TAB_BAR_H - 8), 6, Color_Bg)
		}
		tc := i == room.active ? Color_Text : Color_TextDim
		rl.DrawText(to_cstring(label), tx + TAB_PAD_X, (TAB_BAR_H - FONT_SIZE)/2, FONT_SIZE, tc)
		tx += tw + TAB_GAP
	}

	// Background-activity indicator: a pulsing dot if any non-active session
	// is busy (streaming in the background).
	if room_any_busy_except(room, room.active) {
		phase := i32(t * 3) % 2
		dot := phase == 0 ? "●" : "● ●"
		rl.DrawText(to_cstring(dot), screen_w - 56, (TAB_BAR_H - FONT_SIZE)/2, FONT_SIZE, Color_Accent)
	}
}

// Tab label: "1" plus a busy marker when that session is streaming.
tab_label :: proc(s: ^Session, index: int) -> string {
	n := fmt_d(index + 1)
	if session_is_busy(s) {
		return strings.concatenate([]string{n, " …"})
	}
	return n
}
