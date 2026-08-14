package render

// WASM renderer stub.
//
// When compiled to WebAssembly, the application runs in the browser. The WASM
// renderer uses the browser's Canvas API (via JavaScript interop) or WebGL/WebGPU
// for rendering.
//
// For now, this stub falls back to raylib which has WASM support via its
// platform-independent design. A full implementation would use browser APIs
// directly.
//
// TODO: Implement with Canvas/WebGL bindings for WASM target.

WASMRenderer :: struct {
	base:     Renderer,
}

create_wasm_renderer :: proc() -> (Renderer, bool) {
	return create_raylib_renderer()
}
