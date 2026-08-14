package chat

// SSE streaming stub for MVP - real implementation would use net package
// For now, we use MockStream for demonstration

// Mock stream for testing without a real connection
MockStream :: struct {
	tokens:      []string,
	idx:         int,
	delay:       f64,
	accum:       f64,
	active:      bool,
}

mock_stream_init :: proc(m: ^MockStream, tokens: []string) {
	m.tokens = tokens
	m.idx = 0
	m.delay = 0.08 // 80ms between tokens
	m.accum = 0
	m.active = true
}

// Poll returns the next token if enough time has passed
mock_stream_poll :: proc(m: ^MockStream, dt: f64) -> (token: string, ok: bool) {
	if !m.active || m.idx >= len(m.tokens) { return "", false }
	m.accum += dt
	if m.accum >= m.delay {
		m.accum = 0
		token = m.tokens[m.idx]
		m.idx += 1
		if m.idx >= len(m.tokens) {
			m.active = false
		}
		return token, true
	}
	return "", false
}

mock_stream_done :: proc(m: ^MockStream) -> bool {
	return m.idx >= len(m.tokens)
}
