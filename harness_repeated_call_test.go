//go:build !ios_extension && !sidecar_http

// A provider call id is scoped to one open tool block.
package sidecar

import "testing"

// Duplicate starts during an open block, and arguments or a second
// end after it closes, never create a new call or modify its bytes.
// A fresh start after closure must produce an independent result.
func TestHarnessRepeatedCallIdAfterEnd(t *testing.T) {
	stream := &harnessStream{silent: true, toolIndexes: map[string]int{}}
	next := func(kind InferEventKind, id, name, args string) {
		stream.take(&InferEvent{Kind: kind, ToolCall: &InferToolCall{Id: id, Name: name, Arguments: args}})
	}
	next(InferEventToolCallStart, "same", "read", "")
	next(InferEventToolCallArgs, "same", "", "first")
	next(InferEventToolCallStart, "same", "bad", "")
	next(InferEventToolCallStart, "other", "read", "")
	next(InferEventToolCallEnd, "same", "", "")
	next(InferEventToolCallArgs, "same", "", "late")
	next(InferEventToolCallEnd, "same", "bad", "changed")
	next(InferEventToolCallStart, "same", "write", "")
	next(InferEventToolCallArgs, "same", "", "second")
	next(InferEventToolCallEnd, "other", "", "other")
	next(InferEventToolCallEnd, "same", "", "")
	next(InferEventToolCallEnd, "same", "bad", "changed again")
	if len(stream.blocks) != 3 {
		t.Fatalf("got %d blocks", len(stream.blocks))
	}
	for index, want := range [][3]string{{"same", "read", "first"}, {"other", "read", "other"}, {"same", "write", "second"}} {
		block := stream.blocks[index]
		call := block.toolCall
		if !block.closed || call == nil || call.Id != want[0] || call.Name != want[1] || string(call.Arguments) != want[2] {
			t.Fatalf("block %d got %+v, wanted %v", index, call, want)
		}
	}
	if stream.blocks[0].toolCall == stream.blocks[2].toolCall || stream.blocks[0].text.String() != "first" {
		t.Fatal("a later execution overwrote the first one")
	}
}
