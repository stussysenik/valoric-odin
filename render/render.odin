package render

// Render abstraction layer. The chat UI is drawn through this interface,
// so the same UI code can target different backends:
//   - Raylib (native, Metal-backed on macOS)
//   - WebGPU (cross-platform GPU)
//   - WASM (web target)
// The interface is minimal: clear, draw_rect, draw_rounded_rect, draw_text,
// measure text, and present.

import "core:fmt"
import rl "rl:raylib"

// Color type
Color :: struct {
	r, g, b, a: u8
}

color_u32 :: proc(c: u32) -> Color {
	return Color{
		r = u8((c >> 16) & 0xff),
		g = u8((c >> 8) & 0xff),
		b = u8(c & 0xff),
		a = 0xff,
	}
}

// Rectangle
Rect :: struct {
	x, y, w, h: f32
}

// Render trait - a vtable of render operations
Renderer :: struct {
	// State
	width:  i32,
	height: i32,
	fps:    i32,
	title:  string,

	// Vtable
	clear:          proc(r: ^Renderer, color: Color),
	draw_rect:      proc(r: ^Renderer, rect: Rect, color: Color),
	draw_rounded:   proc(r: ^Renderer, rect: Rect, radius: f32, color: Color),
	draw_text:      proc(r: ^Renderer, text: string, x, y: i32, size: i32, color: Color),
	measure_text:   proc(r: ^Renderer, text: string, size: i32) -> i32,
	present:        proc(r: ^Renderer),
	should_close:   proc(r: ^Renderer) -> bool,
	poll_events:    proc(r: ^Renderer),
	get_time:       proc(r: ^Renderer) -> f64,
	get_dt:         proc(r: ^Renderer) -> f32,
	// Input
	get_key:        proc(r: ^Renderer) -> rl.KeyboardKey,
	get_char:       proc(r: ^Renderer) -> rune,
	mouse_pos:      proc(r: ^Renderer) -> (x, y: i32),
	mouse_down:     proc(r: ^Renderer) -> bool,
	wheel:          proc(r: ^Renderer) -> f32,
	// Lifecycle
	init:           proc(r: ^Renderer, w, h: i32, title: string) -> bool,
	destroy:        proc(r: ^Renderer),
}

// Target identifiers
Target :: enum i32 {
	Native = 0, // Raylib on current platform (Metal on macOS)
	WebGPU  = 1, // WebGPU backend
	WASM    = 2, // WebAssembly target
	Metal   = 3, // Explicit Metal target
}

target_name :: proc(t: Target) -> string {
	switch t {
	case .Native: return "native"
	case .WebGPU: return "webgpu"
	case .WASM:   return "wasm"
	case .Metal:  return "metal"
	}
	return ""
}

// Create a renderer for the given target
// For now, only Native (raylib) is fully implemented
create_renderer :: proc(target: Target) -> (Renderer, bool) {
	switch target {
	case .Native, .Metal:
		return create_raylib_renderer()
	case .WebGPU:
		return create_webgpu_renderer()
	case .WASM:
		return create_wasm_renderer()
	}
	return Renderer{}, false
}

// Default target - can be overridden at build time
TARGET :: Target.Native
