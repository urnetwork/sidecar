package urbash

import (
	"context"
	"io/fs"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
	"github.com/urnetwork/sidecar/curl"
)

// Curl's files that say whose they are.
type testNamedFiles struct {
	curl.Files
	owner string
	asked *[]string
}

func (self *testNamedFiles) Open(ctx context.Context, name string, flag int) (curl.File, error) {
	*self.asked = append(*self.asked, self.owner+" "+name)
	return self.Files.Open(ctx, testOwnName(name), flag)
}

func (self *testNamedFiles) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	return self.Files.Stat(ctx, testOwnName(name))
}

// A name from the folder that the caller stands in.
func testOwnName(name string) string {
	if path.IsAbs(name) {
		return name
	}
	return path.Join("/own", name)
}

func newTestNamedFiles(t *testing.T, owner string, asked *[]string, names ...string) *testNamedFiles {
	t.Helper()
	memory := bash.NewMemoryFiles(bash.DefaultSettings(), time.Now)
	for _, name := range names {
		for at := range name {
			if name[at] == '/' && 0 < at {
				if err := memory.Mkdir(t.Context(), name[:at]); err != nil && !os.IsExist(err) {
					t.Fatal(err)
				}
			}
		}
		if strings.HasSuffix(name, "/") {
			continue
		}
		file, err := memory.Open(t.Context(), name, os.O_CREATE|os.O_WRONLY)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return &testNamedFiles{Files: NewCurlFiles(memory), owner: owner, asked: asked}
}

// Every form of a network file's name means it, for reading and for writing, where the caller's own files have nothing
// there. What could be either is read here and written nowhere (CO-261, CO-249).
func TestCurlFilesTakeEveryFormOfAName(t *testing.T) {
	const both = "it can be /own/evs/both/a.md here or /evs/both/a.md in the network. Write that for the network's, or the name alone from its folder here"
	for _, each := range []struct {
		word string
		// Whose file is read, and whose is written, "" for none.
		read    string
		written string
		refusal string
	}{
		{word: "/evs/family/visits.md", read: "evs /evs/family/visits.md", written: "evs /evs/family/visits.md"},
		{word: "evs/family/visits.md", read: "evs /evs/family/visits.md", written: "evs /evs/family/visits.md"},
		{word: "./evs/family/visits.md", read: "evs /evs/family/visits.md", written: "evs /evs/family/visits.md"},
		{word: "/family/visits.md", read: "evs /evs/family/visits.md", written: "evs /evs/family/visits.md"},
		{word: "ur://plum/family/visits.md", read: "other /evs/family/visits.md", written: "other /evs/family/visits.md"},
		{word: "/family/new.md", read: "own /family/new.md", written: "evs /evs/family/new.md"},
		{word: "/family/2027/new.md", read: "own /family/2027/new.md", written: "evs /evs/family/2027/new.md"},
		{word: "/etc/hosts", read: "own /etc/hosts", written: "own /etc/hosts"},
		{word: "/etc/new", read: "own /etc/new", written: "own /etc/new"},
		{word: "/none/new", read: "own /none/new", written: "own /none/new"},
		{word: "/tmp/family/x", read: "own /tmp/family/x", written: "own /tmp/family/x"},
		{word: "visits.md", read: "own visits.md", written: "own visits.md"},
		{word: "/family", read: "own /family", written: "own /family"},
		{word: "evs/both/a.md", read: "own evs/both/a.md", refusal: both},
		{word: "/home/dana/a.md", read: "own /home/dana/a.md", written: "own /home/dana/a.md"},
	} {
		asked := []string{}
		other := newTestNamedFiles(t, "other", &asked, "/evs/family/visits.md")
		files := &CurlFiles{
			Own:  newTestNamedFiles(t, "own", &asked, "/own/evs/both/a.md", "/etc/hosts", "/home/dana/"),
			Evs:  newTestNamedFiles(t, "evs", &asked, "/evs/family/visits.md", "/evs/both/a.md", "/evs/home/x"),
			Full: testOwnName,
			Address: func(_ context.Context, address string) (curl.Files, string, error) {
				return other, "/evs/" + strings.TrimPrefix(address, "ur://plum/"), nil
			},
		}
		if _, err := files.Open(t.Context(), each.word, os.O_RDONLY); len(asked) != 1 || asked[0] != each.read || err != nil && !os.IsNotExist(err) {
			t.Errorf("%s is read as %q, %v", each.word, asked, err)
		}
		asked = asked[:0]
		_, err := files.Open(t.Context(), each.word, os.O_WRONLY|os.O_CREATE)
		if each.refusal != "" {
			if len(asked) != 0 || err == nil || !strings.Contains(err.Error(), each.refusal) {
				t.Errorf("%s is written as %q, %v", each.word, asked, err)
			}
		} else if len(asked) != 1 || asked[0] != each.written {
			t.Errorf("%s is written as %q, %v", each.word, asked, err)
		}
	}
}
