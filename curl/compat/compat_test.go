package compat

import (
	"flag"
	"net"
	"testing"

	shell "github.com/urnetwork/sidecar/bash/compat"
)

var updateOurs = flag.Bool("update-ours", false, "record what our curl answers for the cases that are marked as different")

const casesFolder = "../testdata/compat"

type testSide struct {
	server *Server
	plain  net.Listener
	secure net.Listener
}

func newTestSide(t *testing.T) *testSide {
	t.Helper()
	server, err := NewServer(shell.RunTime)
	if err != nil {
		t.Fatal(err)
	}
	side := &testSide{server: server}
	for _, listener := range []*net.Listener{&side.plain, &side.secure} {
		made, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { made.Close() })
		*listener = made
	}
	go server.Serve(side.plain, false)
	go server.Serve(side.secure, true)
	return side
}

func (self *testSide) answer(t *testing.T, script string) *shell.Answer {
	t.Helper()
	files, err := Tree(t.Context(), casesFolder)
	if err != nil {
		t.Fatal(err)
	}
	before, err := shell.Snapshot(t.Context(), files, "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	self.server.Reset()
	clock := NewClock(shell.RunTime)
	conns := NewConns()
	self.server.OnHang = func(client string, byteCount int) {
		conns.Await(client, byteCount)
		clock.Next()
	}
	answer := Run(t.Context(), files, script, Sender(self.plain, self.secure, self.server.Authority, clock, conns), clock)
	after, err := shell.Snapshot(t.Context(), files, "/tmp")
	if err != nil {
		t.Fatal(err)
	}
	answer.Changes = shell.Changes(before, after)
	return answer
}

// Every case does here what it did with real curl: the same output, words, status and files. One that has to be different
// does what was recorded for it, and says why.
func TestCurlDoesAsTheRealOne(t *testing.T) {
	families, err := shell.ReadFamilies(casesFolder)
	if err != nil {
		t.Fatal(err)
	}
	side := newTestSide(t)
	for _, family := range families {
		scriptEntries, err := family.Entries()
		if err != nil {
			t.Fatal(err)
		}
		for _, one := range family.Cases {
			entry := scriptEntries[one.Script]
			ours := side.answer(t, one.Script)
			if entry == nil || entry.Real == nil {
				t.Errorf("%s: %s\nhas no answer yet: go run ./tools/curlcompat\n%+v", family.Path, one.Script, ours)
				continue
			}
			difference := shell.Difference(entry.Real, ours)
			switch {
			case one.Differs == "" && difference != "":
				t.Errorf("%s, %s\n%s\n%s", one.Command, one.Class, one.Script, difference)
			case one.Differs != "" && difference == "":
				t.Errorf("%s, %s\n%s\nis marked as different, and isn't: %s", one.Command, one.Class, one.Script, one.Differs)
			case one.Differs != "" && *updateOurs:
				entry.Ours = ours
			case one.Differs != "" && entry.Ours == nil:
				t.Errorf("%s, %s\n%s\nis different, and ours isn't recorded: go test ./curl/compat -update-ours\n%+v", one.Command, one.Class, one.Script, ours)
			case one.Differs != "":
				if moved := shell.Difference(entry.Ours, ours); moved != "" {
					t.Errorf("%s, %s\n%s\nno longer does what was recorded for ours: %s", one.Command, one.Class, one.Script, moved)
				}
			}
		}
		if *updateOurs {
			if err := family.WriteEntries(scriptEntries); err != nil {
				t.Fatal(err)
			}
		}
	}
}
