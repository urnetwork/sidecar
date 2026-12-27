// How the driver tells an actor blocked where no barrier sees it from one that is only slow, once it
// has kept the baton past settings.StallTimeout (§22.8's determinism row). Wall time alone cannot: on a
// loaded machine a starved actor crosses any bound short of the wait's own. So the driver reads the
// runtime's goroutine dump, whose headers give each goroutine's state and whose last frame names the
// goroutine that started it.
//
// The holder is blocked when its goroutine is parked on a channel, a lock or a sleep, every goroutine
// it started, and those started in turn, is parked the same way, and no goroutine anywhere is running,
// waiting for a processor or waiting for a store's answer. Anything else is work that may yet bring it
// to its next barrier: its own goroutine running, runnable or in a system call, a goroutine of its own
// doing so or waiting on the network, or a free goroutine at work, which may be what it waits for. A
// state this file does not know counts as work, so the doubt keeps the baton where it is and the
// schedule's order with it. And it is blocked in one wait: one found in another wait at each reading
// moved between them (BarrierDriver.checkStall).
//
// A goroutine waiting for a store's answer is parked on a channel as a blocked one is, while the store
// is at work in a process no dump shows. An HTTP request's answer comes through its pooled connection's
// reader, which the goroutine that dialed started, and that one is gone; so the reader is no one's own.
// What tells the wait is the client's function on its stack (goroutineAnswerFunctions). Idle
// connections have readers parked on the network too, but no goroutine in such a function, so they hide
// no blocked actor.
//
// The doubt this leaves: a request whose answer only another actor can bring about, from a handler of
// this process that waits for one, reads as work, and so does everything while a free goroutine holds a
// long poll open. A holder blocked then keeps the baton until settings.AwaitTimeout fails the wait,
// whose error names it and what it was seen doing.
//
// What this cannot see stays as it was, a stall: a holder waiting on a goroutine it did not start that
// is itself in a system call, or waiting on the network for anything but such an answer.

package sidecartest

import (
	"bytes"
	"fmt"
	"runtime"
	"strconv"
)

// The wait reasons of a goroutine that only another goroutine, or the clock, sets going again
// (runtime's waitReasonStrings).
var goroutineBlockedStates = map[string]bool{
	"chan receive":            true,
	"chan receive (nil chan)": true,
	"chan send":               true,
	"chan send (nil chan)":    true,
	"select":                  true,
	"select (no cases)":       true,
	"semacquire":              true,
	"sleep":                   true,
	"sync.Cond.Wait":          true,
	"sync.Mutex.Lock":         true,
	"sync.RWMutex.Lock":       true,
	"sync.RWMutex.RLock":      true,
	"sync.WaitGroup.Wait":     true,
}

// The functions of the clients of T3's stores that return only with the store's answer, each with what a
// goroutine that has one on its stack waits for: net/http for MinIO and server's api, pgx for Postgres,
// whose reads a slow write hands to a goroutine of the connection's own, and go-redis. The names are as
// a dump prints them, so a client's new version that renames one fails the test that waits in it:
// barrier_test.go's, and server's sidecart3/stall_answers_test.go for the two clients this module does
// not import.
var goroutineAnswerFunctions = map[string]string{
	"net/http.(*Transport).RoundTrip":                             "an HTTP answer",
	"github.com/jackc/pgx/v5/pgconn.(*PgConn).peekMessage":        "an answer from Postgres",
	"github.com/redis/go-redis/v9.(*baseClient).withConn":         "an answer from Redis",
	"github.com/redis/go-redis/v9.(*baseClient).withPipelineConn": "an answer from Redis",
}

// The states of a goroutine at work on a processor or waiting for one. A dump stops the world, so
// every goroutine it interrupts reads as runnable, and only the one that took it as running.
var goroutineWorkingStates = map[string]bool{
	"running":  true,
	"runnable": true,
}

// One goroutine of a dump.
type goroutineState struct {
	id uint64
	// its header's status or wait reason, without the wait's length and the rest after a comma
	state string
	// its innermost frame's function, for a message
	function string
	// the goroutine that started it; zero when the dump names none
	creatorId uint64
	// the store's answer it waits for (goroutineAnswerFunctions); empty when it waits for none
	answer string
	// its frames as the dump has them, without the header, whose wait's length grows: two readings that
	// find the same frames found it in one wait. A part of the dump
	frames []byte
}

// Every goroutine the runtime lists, the caller first. Stops the world while it copies the stacks.
func dumpGoroutines(dumpByteCount int) []*goroutineState {
	dump := make([]byte, max(dumpByteCount, 1))
	for {
		if n := runtime.Stack(dump, true); n < len(dump) {
			return parseGoroutineDump(dump[:n])
		}
		// a full buffer is a cut dump
		dump = make([]byte, 2*len(dump))
	}
}

// Reads runtime.Stack's text: a block for each goroutine, headed `goroutine 7 [chan receive, 2
// minutes]:` with the header's labels after the bracket, and ended, for all but the first of a
// program, by `created by <function> in goroutine 3`.
func parseGoroutineDump(dump []byte) []*goroutineState {
	states := []*goroutineState{}
	var current *goroutineState
	// the dump from current's first frame on
	var framed []byte
	endFrames := func(rest []byte) {
		if current != nil {
			// without the blank line that all but the dump's last block end with
			current.frames = bytes.TrimSpace(framed[:len(framed)-len(rest)])
		}
	}
	headed := false
	for 0 < len(dump) {
		rest := dump
		var line []byte
		line, dump, _ = bytes.Cut(dump, []byte("\n"))
		if after, found := bytes.CutPrefix(line, []byte("goroutine ")); found && bytes.HasSuffix(line, []byte(":")) {
			endFrames(rest)
			current = nil
			framed = dump
			idText, header, _ := bytes.Cut(after, []byte(" "))
			id, err := strconv.ParseUint(string(idText), 10, 64)
			if err != nil {
				continue
			}
			_, state, bracketed := bytes.Cut(header, []byte("["))
			if !bracketed {
				continue
			}
			state, _, _ = bytes.Cut(state, []byte("]"))
			state, _, _ = bytes.Cut(state, []byte(","))
			current = &goroutineState{id: id, state: string(state)}
			states = append(states, current)
			headed = true
			continue
		}
		if current == nil {
			continue
		}
		function := line
		if index := bytes.LastIndexByte(function, '('); 0 <= index {
			function = function[:index]
		}
		if headed {
			headed = false
			current.function = string(function)
		}
		if answer, found := goroutineAnswerFunctions[string(function)]; found && current.answer == "" {
			current.answer = answer
		}
		if after, found := bytes.CutPrefix(line, []byte("created by ")); found {
			if index := bytes.LastIndex(after, []byte(" in goroutine ")); 0 <= index {
				if creatorId, err := strconv.ParseUint(string(after[index+len(" in goroutine "):]), 10, 64); err == nil {
					current.creatorId = creatorId
				}
			}
		}
	}
	endFrames(nil)
	return states
}

// Whether the run on goroutine holderId is blocked as this file's head says, and what the dump showed,
// for the trace of a failed wait. states is a dump its caller took, so its first entry, the caller, is
// no one's work. runGoroutineIds are the goroutines of every run: another run a holder's goroutine
// started is under the baton itself, so the holder's own goroutines stop there. frames are a blocked
// holder's, which say which wait it is in; empty for one that is not blocked.
func goroutinesBlocked(states []*goroutineState, holderId uint64, runGoroutineIds map[uint64]bool) (blocked bool, seen string, frames string) {
	var holder *goroutineState
	creatorIdStates := map[uint64][]*goroutineState{}
	for index, state := range states {
		if index == 0 {
			continue
		}
		if state.id == holderId {
			holder = state
		}
		creatorIdStates[state.creatorId] = append(creatorIdStates[state.creatorId], state)
	}
	if holder == nil {
		// not started yet, or at its end, where it hands the baton on
		return false, "its goroutine not in the dump", ""
	}
	if holder.answer != "" {
		return false, fmt.Sprintf("its goroutine in %s at %s, waiting for %s", holder.state, holder.function, holder.answer), ""
	}
	if !goroutineBlockedStates[holder.state] {
		return false, fmt.Sprintf("its goroutine %s in %s", holder.state, holder.function), ""
	}
	for index, state := range states {
		if 0 < index && state.answer != "" {
			return false, fmt.Sprintf(
				"its goroutine in %s at %s while goroutine %d waits for %s",
				holder.state, holder.function, state.id, state.answer,
			), ""
		}
	}
	own := map[uint64]bool{holder.id: true}
	for queue := []uint64{holder.id}; 0 < len(queue); queue = queue[1:] {
		for _, started := range creatorIdStates[queue[0]] {
			if own[started.id] || runGoroutineIds[started.id] {
				continue
			}
			own[started.id] = true
			if !goroutineBlockedStates[started.state] {
				return false, fmt.Sprintf(
					"its goroutine in %s at %s while goroutine %d, which it started, is %s in %s",
					holder.state, holder.function, started.id, started.state, started.function,
				), ""
			}
			queue = append(queue, started.id)
		}
	}
	for index, state := range states {
		if index == 0 || own[state.id] {
			continue
		}
		if goroutineWorkingStates[state.state] {
			return false, fmt.Sprintf(
				"its goroutine in %s at %s while goroutine %d, not one it started, is %s in %s",
				holder.state, holder.function, state.id, state.state, state.function,
			), ""
		}
	}
	return true, fmt.Sprintf("its goroutine in %s at %s, with nothing it started and nothing else at work", holder.state, holder.function), string(holder.frames)
}
