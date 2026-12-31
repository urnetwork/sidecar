package scriptevs

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestEvsPathOfAnAddress(t *testing.T) {
	const id = "019a0000-0000-7000-8000-000000000001"
	for _, one := range []struct {
		word, name, network string
		ok                  bool
	}{
		{word: "ur://plum/" + id + "/docs/a.md", name: "/evs/id:" + id + "/docs/a.md", network: "plum", ok: true},
		{word: "ur://plum/" + id, name: "/evs/id:" + id, network: "plum", ok: true},
		{word: "ur://plum", name: "/evs", network: "plum", ok: true}, {word: "ur://plum/", name: "/evs", network: "plum", ok: true},
		{word: "/evs/notes", name: "/evs/notes", ok: true}, {word: "/evs", name: "/evs", ok: true},
		{word: "README.md", name: "README.md"}, {word: "/etc/hosts", name: "/etc/hosts"}, {word: "/evsother", name: "/evsother"},
	} {
		if name, network, ok := EvsPath(one.word); name != one.name || network != one.network || ok != one.ok {
			t.Errorf("%s: %s, %q, %t", one.word, name, network, ok)
		}
	}
}

// A script has the files of one network, by its name in an address or without it. A file of another network is never taken
// for one of the same name here.
func TestAddressNameIsOfOneNetwork(t *testing.T) {
	run := &testRun{t: t, notesId: sidecar.NewId()}
	id := run.notesId.String()
	for _, one := range []struct {
		network, address, name, refusal string
	}{
		{address: "ur://plum-home/notes/a.txt", name: "/evs/notes/a.txt"},
		{address: "ur://Plum-Home/notes/a.txt", name: "/evs/notes/a.txt"},
		{address: "ur://plum-home/" + id + "/a.txt", name: "/evs/id:" + id + "/a.txt"},
		{address: "ur://notes/a.txt", name: "/evs/notes/a.txt"},
		{address: "ur://" + id + "/a.txt", name: "/evs/id:" + id + "/a.txt"},
		{network: "home", address: "ur://home/notes/a.txt", name: "/evs/notes/a.txt"},
		{address: "ur://work/notes/a.txt", refusal: "the files here are those of the network plum-home, and work is neither that nor one of its repositories"},
		{network: "home", address: "ur://work/notes/a.txt", refusal: "the files here are those of the network home, and work is neither that nor one of its repositories"},
	} {
		name, err := (&Evs{Network: one.network, Call: run.files}).AddressName(t.Context(), one.address)
		if name != one.name || (err == nil) != (one.refusal == "") || err != nil && err.Error() != one.refusal {
			t.Errorf("%s in %q: %s, %v", one.address, one.network, name, err)
		}
	}
}
