package kernel
Writer :: enum i32 { Human = 0, Golem = 1, Import = 2 }
Event :: struct { seq, t: i64, w: Writer }
