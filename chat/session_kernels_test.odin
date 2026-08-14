package chat

// Tests for the kernel audit trail wiring. The claim under test: the kernel
// log is the source of truth for session counters, and the incremental fold
// cache never diverges from a full replay. These are logic tests — the cheap
// channel per the project ethos — and they prove the kernel is load-bearing
// rather than decorative.

import "core:log"
import "core:testing"
import k "vo:kernel"

// expect_i64: assert two i64 counters match, logging a clear line on mismatch.
expect_i64 :: proc(t: ^testing.T, name: string, got, want: i64) {
	if got != want {
		log.errorf("FAIL  %s: got %d, want %d", name, got, want)
	} else {
		log.infof("ok    %s = %d", name, got)
	}
}

// Helper: set input then submit, mimicking the UI's submit path.
submit_input :: proc(s: ^Session, text: string, tm: u64) {
	s.input = text
	session_submit(s, tm)
}

@(test)
test_kernel_counters :: proc(t: ^testing.T) {
	log.info("== kernel counters: submit + stream ==")
	p := provider_local("127.0.0.1", 4640, "/v0/golem")
	s: Session
	session_init(&s, p)
	defer session_destroy(&s)

	tm: u64 = 1000

	// One human message.
	submit_input(&s, "hello", tm); tm += 100
	expect_i64(t, "human after 1 submit", session_human_count(&s), 1)

	// Begin a 3-token reply, stream, end.
	session_begin_stream(&s, tm); tm += 10
	tokens := []string{"hello ", "world", "!"}
	for tok in tokens {
		s.stream_tick = f64(tm) / 1000.0
		session_stream_token(&s, tok)
		tm += 80
	}
	expect_i64(t, "golem tokens mid-stream", session_golem_tokens(&s), 3)

	session_end_stream(&s)
	expect_i64(t, "golem tokens after end", session_golem_tokens(&s), 3)
	expect_i64(t, "human unchanged", session_human_count(&s), 1)

	// A second human message after the reply.
	submit_input(&s, "again", tm)
	expect_i64(t, "human after 2 submits", session_human_count(&s), 2)

	// The fold over the raw log must reproduce the counters exactly — this is
	// the proof the cache is not a second source of truth.
	events := k.log_events(&s.kernel_log)
	full := k.fold(events)
	human_v, human_ok := k.state_field(&full, Kernel_Node, Kernel_Human_Field)
	golem_v, golem_ok := k.state_field(&full, Kernel_Node, Kernel_Golem_Field)
	expect_i64(t, "fold reproduces human", human_v, 2)
	testing.expect(t, human_ok, "fold human present")
	expect_i64(t, "fold reproduces golem", golem_v, 3)
	testing.expect(t, golem_ok, "fold golem present")

	// The cache must equal the full replay at every point — spot check now.
	expect_i64(t, "cache == fold (human)", session_human_count(&s), human_v)
	expect_i64(t, "cache == fold (golem)", session_golem_tokens(&s), golem_v)
}

@(test)
test_kernel_coalesce_reply_is_one_op :: proc(t: ^testing.T) {
	log.info("== coalesce: one reply = one gesture op ==")
	p := provider_local("127.0.0.1", 4640, "/v0/golem")
	s: Session
	session_init(&s, p)
	defer session_destroy(&s)

	tm: u64 = 5000
	submit_input(&s, "q", tm); tm += 100
	session_begin_stream(&s, tm); tm += 10
	for i in 0..<5 {
		s.stream_tick = f64(tm) / 1000.0
		session_stream_token(&s, "tok ")
		tm += 50
	}
	session_end_stream(&s)

	events := k.log_events(&s.kernel_log)
	ops := k.coalesce(events)

	// Expect exactly one gesture op spanning the MarkOpen..MarkClose pair.
	got_gesture := 0
	for op in ops {
		log.infof("  op: name=%q from=%d to=%d", op.name, op.from, op.to)
		if op.name == "gesture:stream" { got_gesture += 1 }
	}
	expect_i64(t, "gesture ops from one reply", i64(got_gesture), 1)
}

@(test)
test_kernel_multiple_replies :: proc(t: ^testing.T) {
	log.info("== kernel: two replies, two gestures, counts accumulate ==")
	p := provider_local("127.0.0.1", 4640, "/v0/golem")
	s: Session
	session_init(&s, p)
	defer session_destroy(&s)

	tm: u64 = 9000
	for reply in 0..<2 {
		submit_input(&s, "q", tm); tm += 100
		session_begin_stream(&s, tm); tm += 10
		for i in 0..<2 {
			s.stream_tick = f64(tm) / 1000.0
			session_stream_token(&s, "x")
			tm += 50
		}
		session_end_stream(&s)
		tm += 200
	}

	expect_i64(t, "human = 2", session_human_count(&s), 2)
	expect_i64(t, "golem = 4 (2 replies x 2 tokens)", session_golem_tokens(&s), 4)

	events := k.log_events(&s.kernel_log)
	ops := k.coalesce(events)
	gestures := 0
	for op in ops { if op.name == "gesture:stream" { gestures += 1 } }
	expect_i64(t, "two replies => two gesture ops", i64(gestures), 2)

	// Full replay agrees with the live cache.
	full := k.fold(events)
	gv, _ := k.state_field(&full, Kernel_Node, Kernel_Golem_Field)
	expect_i64(t, "fold golem = 4", gv, 4)
}
