package main

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A clock whose timers a test ends.
type testUrMailFileClock struct {
	sidecar.RealClock
	stateLock sync.Mutex
	timers    []func()
	// what After answers; nil for never
	after chan time.Time
}

func (self *testUrMailFileClock) After(timeout time.Duration) <-chan time.Time {
	return self.after
}

func (self *testUrMailFileClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	index := len(self.timers)
	self.timers = append(self.timers, function)
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		standing := self.timers[index] != nil
		self.timers[index] = nil
		return standing
	}
}

// Ends every timer standing, and says how many there were.
func (self *testUrMailFileClock) end() int {
	self.stateLock.Lock()
	timers := self.timers
	self.timers = make([]func(), len(timers))
	self.stateLock.Unlock()
	count := 0
	for _, function := range timers {
		if function != nil {
			function()
			count += 1
		}
	}
	return count
}

// An app reads a file in parts that make it whole, over the socket, for one decoding of it.
func TestUrMailFileComesInParts(t *testing.T) {
	client := &testUrMailInboxClient{}
	target := &testUrMailInboxTarget{client: client}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	ref := testUrMailInboxMessage(1, sidecar.MailTrustUntrusted).Id
	got := []byte{}
	for part := 0; ; part += 1 {
		reply := &urMailReadFileReply{}
		params := map[string]any{"network": "acme", "id": ref, "file": 2, "offset": len(got)}
		if err := control.Call(t.Context(), urMethodMailReadFile, params, false, reply); err != nil {
			t.Fatal(err)
		}
		if reply.File == nil || reply.File.Name != "lease.pdf" || reply.File.Number != 2 || reply.Trust != sidecar.MailTrustUntrusted ||
			reply.Offset != int64(len(got)) || urMailFilePartByteCount < len(reply.Data) || len(reply.Data) == 0 {
			t.Fatalf("part %d is %+v of %d bytes", part, reply.File, len(reply.Data))
		}
		got = append(got, reply.Data...)
		if reply.File.ByteCount <= int64(len(got)) {
			break
		}
	}
	if !bytes.Equal(got, testUrMailFile()) || len(client.reads) != 1 {
		t.Errorf("%d bytes from %d decodings", len(got), len(client.reads))
	}
	if err := control.Call(t.Context(), urMethodMailReadFile, map[string]any{"id": ref, "file": 1, "offset": 1 << 40}, false, &urMailReadFileReply{}); err == nil {
		t.Error("a part past the end answered")
	}
}

// What is decoded is let go at the last part, once the message is gone, and after a minute without a next part. Four files
// are read side by side, and one more ends the one asked for longest ago.
func TestUrMailFileIsLetGo(t *testing.T) {
	clock := &testUrMailFileClock{}
	files := newUrMailFiles(clock)
	opened := []*sidecar.MailOpenedFile{}
	open := func(ctx context.Context) (*sidecar.MailOpenedFile, error) {
		file, err := (&testUrMailInboxClient{}).OpenFile(ctx, sidecar.MailMessageRef{}, 1)
		opened = append(opened, file)
		return file, err
	}
	here := func() error { return nil }
	first, second, third := urMailFileKey{number: 1}, urMailFileKey{number: 2}, urMailFileKey{number: 3}
	part := func(key urMailFileKey, number int64, here func() error) error {
		_, err := files.part(t.Context(), key, number*urMailFilePartByteCount, here, open)
		return err
	}
	for _, step := range []struct {
		name   string
		key    urMailFileKey
		part   int64
		opened int
		kept   int
	}{
		{"the first part", first, 0, 1, 1}, {"the next", first, 1, 1, 1}, {"the last", first, 2, 1, 0},
		{"again", first, 0, 2, 1}, {"another file", second, 0, 3, 2}, {"the first beside it", first, 1, 3, 2},
		{"a third", third, 0, 4, 3}, {"a fourth", urMailFileKey{number: 4}, 0, 5, 4}, {"a fifth", urMailFileKey{number: 5}, 0, 6, 4},
		{"the first is still there", first, 1, 6, 4}, {"the second went", second, 1, 7, 4}, {"and then the third", third, 1, 8, 4},
	} {
		if err := part(step.key, step.part, here); err != nil || len(opened) != step.opened || len(files.files) != step.kept {
			t.Fatalf("%s: %v, %d opened, %d kept", step.name, err, len(opened), len(files.files))
		}
	}
	gone := errors.New("the message is gone")
	if err := part(first, 2, func() error { return gone }); !errors.Is(err, gone) || len(files.files) != 3 {
		t.Errorf("an erased message's file: %v, %d kept", err, len(files.files))
	}
	if err := part(first, 9, here); !errors.Is(err, sidecar.ErrMailClientInvalid) || len(files.files) != 3 {
		t.Errorf("a part past the end: %v, %d kept", err, len(files.files))
	}
	if err := part(first, 0, here); err != nil || clock.end() != 4 || len(files.files) != 0 || clock.end() != 0 {
		t.Errorf("after a minute: %v, %d kept", err, len(files.files))
	}
	for index, file := range opened {
		if _, err := file.Bytes.ReadAt(make([]byte, 1), 0); err == nil {
			t.Errorf("file %d was not given back", index)
		}
	}
}

// A file that is slow to come is waited for over several calls, one reading of it, and is given up where nobody asks on
// or four others are asked for.
func TestUrMailFileIsWaitedFor(t *testing.T) {
	clock := &testUrMailFileClock{after: make(chan time.Time, 8)}
	files := newUrMailFiles(clock)
	key := urMailFileKey{number: 1}
	here := func() error { return nil }
	readings, comes := make(chan context.Context, 8), make(chan struct{})
	open := func(ctx context.Context) (*sidecar.MailOpenedFile, error) {
		readings <- ctx
		select {
		case <-comes:
			return (&testUrMailInboxClient{}).OpenFile(ctx, sidecar.MailMessageRef{}, 1)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	for range 2 {
		clock.after <- time.Time{}
		if reply, err := files.part(t.Context(), key, 0, here, open); err != nil || !reply.Waiting || reply.File != nil {
			t.Fatalf("while it comes: %+v, %v", reply, err)
		}
	}
	// a caller that leaves ends nothing for the next
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := files.part(ctx, key, 0, here, open); !errors.Is(err, context.Canceled) {
		t.Errorf("a caller that left: %v", err)
	}
	close(comes)
	if reply, err := files.part(t.Context(), key, 0, here, open); err != nil || reply.Waiting || len(reply.Data) != urMailFilePartByteCount {
		t.Fatalf("once it came: %v", err)
	}
	if len(readings) != 1 || (<-readings).Err() != nil {
		t.Error("it was read again, or given up")
	}

	comes = make(chan struct{})
	for name, leave := range map[string]func(){
		"nobody asks on": func() { clock.end() },
		"four others are asked for": func() {
			for number := range urMailFileMaxCount {
				clock.after <- time.Time{}
				files.part(t.Context(), urMailFileKey{number: number + 3}, 0, here, func(ctx context.Context) (*sidecar.MailOpenedFile, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				})
			}
		},
	} {
		clock.after <- time.Time{}
		if reply, err := files.part(t.Context(), urMailFileKey{number: 2}, 0, here, open); err != nil || !reply.Waiting {
			t.Fatalf("%s: %+v, %v", name, reply, err)
		}
		reading := <-readings
		leave()
		select {
		case <-reading.Done():
		case <-time.After(time.Minute):
			t.Errorf("%s: it is read on", name)
		}
	}
	clock.end()
}
