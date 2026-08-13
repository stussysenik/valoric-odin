package main
import "core:fmt"
import k "vo:kernel/event"
import d "vo:ds/tokens"
main :: proc() {
    e := k.Event{seq=1, t=0, w=.Human}
    fmt.printf("event seq=%d bg=%x accent=%x\n", e.seq, d.Bg, d.Accent)
}
