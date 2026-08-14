package render

// WebGPU renderer stub.
//
// WebGPU is the modern cross-platform GPU API. On native, it maps to Vulkan,
// Metal, or D3D12 depending on platform. On web, it maps to the browser's
// WebGPU implementation.
//
// For now, this stub demonstrates the architecture. A full implementation would
// use a WebGPU bindings library (e.g., `wgpu-native` via C interop or a pure-Odin
// WebGPU bindings package).
//
// The WebGPU renderer shares the same `Renderer` vtable as the raylib renderer,
// so the UI code is identical. The difference is in the initialization and
// rendering pipeline: WebGPU uses a command encoder, render pass, and queue
// submission, while raylib uses immediate-mode draw calls.
//
// TODO: Implement with actual WebGPU bindings.
// For now, falls back to raylib's WebGPU backend if available.

WebGPURenderer :: struct {
	base:     Renderer,
	// WebGPU-specific state would go here:
	// device:       wgpu.Device,
	// queue:        wgpu.Queue,
	// surface:      wgpu.Surface,
	// swap_chain:   wgpu.SwapChain,
	// command_encoder: wgpu.CommandEncoder,
}

create_webgpu_renderer :: proc() -> (Renderer, bool) {
	// For now, fall back to raylib which uses Metal/OpenGL
	// A real WebGPU implementation would initialize the WebGPU device here
	return create_raylib_renderer()
}
