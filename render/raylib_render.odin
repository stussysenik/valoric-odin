package render

import rl "rl:raylib"

// Raylib renderer implementation for native targets (Metal on macOS)

RaylibRenderer :: struct {
	base:    Renderer,
	init_ok: bool,
}

// Raylib-specific raylib colors to our Color
to_rl_color :: proc(c: Color) -> rl.Color {
	return rl.Color{c.r, c.g, c.b, c.a}
}

// Vtable implementations
rl_clear :: proc(r: ^Renderer, color: Color) {
	rr := cast(^RaylibRenderer)r
	rl.ClearBackground(to_rl_color(color))
}

rl_draw_rect :: proc(r: ^Renderer, rect: Rect, color: Color) {
	rl.DrawRectangle(i32(rect.x), i32(rect.y), i32(rect.w), i32(rect.h), to_rl_color(color))
}

rl_draw_rounded :: proc(r: ^Renderer, rect: Rect, radius: f32, color: Color) {
	rl.DrawRectangleRounded(rl.Rectangle{x = rect.x, y = rect.y, width = rect.w, height = rect.h}, radius, 8, to_rl_color(color))
}

rl_draw_text :: proc(r: ^Renderer, text: string, x, y: i32, size: i32, color: Color) {
	buf: [1024]u8
	n := min(len(text), len(buf)-1)
	copy(buf[:], text)
	buf[n] = 0
	rl.DrawText(cstring(&buf[0]), x, y, size, to_rl_color(color))
}

rl_measure_text :: proc(r: ^Renderer, text: string, size: i32) -> i32 {
	buf: [1024]u8
	n := min(len(text), len(buf)-1)
	copy(buf[:], text)
	buf[n] = 0
	return rl.MeasureText(cstring(&buf[0]), size)
}

rl_present :: proc(r: ^Renderer) {
	rl.EndDrawing()
}

rl_should_close :: proc(r: ^Renderer) -> bool {
	return rl.WindowShouldClose()
}

rl_poll_events :: proc(r: ^Renderer) {
	// raylib polls automatically in EndDrawing/draw cycle
}

rl_get_time :: proc(r: ^Renderer) -> f64 {
	return rl.GetTime()
}

rl_get_dt :: proc(r: ^Renderer) -> f32 {
	return rl.GetFrameTime()
}

rl_get_key :: proc(r: ^Renderer) -> rl.KeyboardKey {
	return rl.GetKeyPressed()
}

rl_get_char :: proc(r: ^Renderer) -> rune {
	return rl.GetCharPressed()
}

rl_mouse_pos :: proc(r: ^Renderer) -> (x, y: i32) {
	mp := rl.GetMousePosition()
	return i32(mp.x), i32(mp.y)
}

rl_mouse_down :: proc(r: ^Renderer) -> bool {
	return rl.IsMouseButtonDown(rl.MouseButton.LEFT)
}

rl_wheel :: proc(r: ^Renderer) -> f32 {
	return rl.GetMouseWheelMove()
}

rl_init :: proc(r: ^Renderer, w, h: i32, title: string) -> bool {
	rr := cast(^RaylibRenderer)r
	buf: [256]u8
	n := min(len(title), len(buf)-1)
	copy(buf[:], title)
	buf[n] = 0
	rl.InitWindow(w, h, cstring(&buf[0]))
	rl.SetTargetFPS(60)
	rr.init_ok = true
	return true
}

rl_destroy :: proc(r: ^Renderer) {
	rl.CloseWindow()
}

create_raylib_renderer :: proc() -> (Renderer, bool) {
	r := RaylibRenderer{}
	r.base = Renderer{
		width = 0, height = 0, fps = 60,
		clear         = rl_clear,
		draw_rect     = rl_draw_rect,
		draw_rounded  = rl_draw_rounded,
		draw_text     = rl_draw_text,
		measure_text  = rl_measure_text,
		present       = rl_present,
		should_close  = rl_should_close,
		poll_events   = rl_poll_events,
		get_time      = rl_get_time,
		get_dt        = rl_get_dt,
		get_key       = rl_get_key,
		get_char      = rl_get_char,
		mouse_pos     = rl_mouse_pos,
		mouse_down    = rl_mouse_down,
		wheel         = rl_wheel,
		init          = rl_init,
		destroy       = rl_destroy,
	}
	return r.base, true
}
