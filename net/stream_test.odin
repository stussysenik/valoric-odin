package net_transport

// Tests for the SSE framing / content-extraction logic. These are the pure,
// socket-independent parts of the transport — the framing parser and the
// OpenAI-compatible `content` scanner. Logic tests are the cheap, high-signal
// channel per the project ethos: they prove the bytes→tokens transform is
// correct without spinning up a live server.

import "core:log"
import "core:strings"
import "core:testing"

expect_str :: proc(t: ^testing.T, name: string, got, want: string) {
	if got != want {
		log.errorf("FAIL  %s: got %q, want %q", name, got, want)
	} else {
		log.infof("ok    %s = %q", name, got)
	}
}

expect_i :: proc(t: ^testing.T, name: string, got, want: int) {
	if got != want {
		log.errorf("FAIL  %s: got %d, want %d", name, got, want)
	} else {
		log.infof("ok    %s = %d", name, got)
	}
}

// One SSE event carrying a single text chunk.
@(test)
test_event_token_basic :: proc(t: ^testing.T) {
	log.info("== event_token: single text chunk ==")
	event := `data: {"id":"chatcmpl-x","choices":[{"delta":{"content":"Hello"},"index":0}]}`
	expect_str(t, "token", event_token(event), "Hello")
}

// Within a single event, multiple `data:` lines are concatenated into one
// payload string (per the SSE spec). The content value is then extracted from
// that joined payload. (Real OpenAI streams use one data: line per event, each
// delimited by a blank line — exercised by test_drain_one_advances.)
@(test)
test_event_token_multiline :: proc(t: ^testing.T) {
	log.info("== event_token: multi-line data concatenated ==")
	event := "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\ndata: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}"
	// Two separate JSON objects are concatenated; extraction returns the first
	// content found. This documents the precise (if unusual) behavior.
	expect_str(t, "token", event_token(event), "Hel")
}

// The terminal [DONE] sentinel yields no token.
@(test)
test_event_token_done :: proc(t: ^testing.T) {
	log.info("== event_token: [DONE] sentinel ==")
	expect_str(t, "done token", event_token("data: [DONE]"), "")
	expect_str(t, "done token lower", event_token("data: [done]"), "")
}

// A chunk that only carries finish_reason (no content) yields no token.
@(test)
test_event_token_no_content :: proc(t: ^testing.T) {
	log.info("== event_token: finish_reason-only chunk ==")
	event := `data: {"choices":[{"delta":{},"finish_reason":"stop","index":0}]}`
	expect_str(t, "no content", event_token(event), "")
}

// extract_content finds the content value and unescapes \" and \\ .
@(test)
test_extract_content_escapes :: proc(t: ^testing.T) {
	log.info("== extract_content: escapes ==")
	payload := `{"delta":{"content":"a \"quoted\" path: C:\\tmp"}}`
	expect_str(t, "escaped", extract_content(payload), `a "quoted" path: C:\tmp`)
}

// drain_one pulls the first complete event out of an accumulator and advances
// past it, leaving the rest for a later poll.
@(test)
test_drain_one_advances :: proc(t: ^testing.T) {
	log.info("== drain_one: returns token, leaves remainder ==")
	ns := new(NetStream)
	defer delete(ns.accum)

	first := `data: {"choices":[{"delta":{"content":"Hi"}}]}`
	second := `data: {"choices":[{"delta":{"content":"Bye"}}]}`
	combined := strings.concatenate([]string{first, "\n\n", second, "\n\n"})
	for i in 0..<len(combined) {
		append(&ns.accum, combined[i])
	}

	got1, got2 := drain_one(ns), drain_one(ns)
	expect_str(t, "first token", got1, "Hi")
	expect_str(t, "second token", got2, "Bye")
	expect_i(t, "accum drained", len(ns.accum), 0)
}

// End-to-end: a real server response is HTTP headers (\r\n block) THEN the SSE
// stream. The header block is the first blank-delimited event and must be
// skipped (event_token returns "") so the real tokens come through. This is the
// path a live provider actually sends — verifying it closes the loop between
// "test strings" and "the wire".
@(test)
test_drain_one_http_headers :: proc(t: ^testing.T) {
	log.info("== drain_one: HTTP header block skipped, tokens follow ==")
	ns := new(NetStream)
	defer delete(ns.accum)

	// Realistic server byte stream: status line + headers + blank line, then two
	// SSE data events. Note \r\n line endings in the header block.
	header := "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n"
	first  := `data: {"choices":[{"delta":{"content":"Hi"}}]}`
	second := `data: {"choices":[{"delta":{"content":"Bye"}}]}`
	combined := strings.concatenate([]string{header, first, "\n\n", second, "\n\n"})
	for i in 0..<len(combined) {
		append(&ns.accum, combined[i])
	}

	got1, got2 := drain_one(ns), drain_one(ns)
	expect_str(t, "first token (past headers)", got1, "Hi")
	expect_str(t, "second token", got2, "Bye")
	expect_i(t, "accum drained", len(ns.accum), 0)
}

// drain_one returns "" until a full event (blank-line delimiter) has arrived,
// so a partial read does not emit a spurious token.
@(test)
test_drain_one_partial :: proc(t: ^testing.T) {
	log.info("== drain_one: partial event waits ==")
	ns := new(NetStream)
	defer delete(ns.accum)

	partial := `data: {"choices":[{"delta":{"content":"Hi"}}]}`
	for i in 0..<len(partial) {
		append(&ns.accum, partial[i])
	}
	expect_str(t, "partial waits", drain_one(ns), "")
	expect_i(t, "accum intact", len(ns.accum), len(`data: {"choices":[{"delta":{"content":"Hi"}}]}`))
}
