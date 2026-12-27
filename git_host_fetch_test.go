//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// What a pack holds by stock git: each object's id and kind, in the pack's order. The pack lands in dir, a repository.
func testGitHostUnpack(t *testing.T, dir string, pack []byte) string {
	t.Helper()
	// not strict: a history that came without its files names objects the pack doesn't hold
	command := exec.Command("git", "index-pack", "--stdin")
	command.Dir, command.Stdin = dir, bytes.NewReader(pack)
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return gitStock(t, dir, "cat-file", "--batch-all-objects", "--batch-check=%(objecttype)")
}

// A fetch brings the history of the refs asked for, whole by version 0 and without its files where a version 2 host
// leaves them out, then the files by the ids the history names, then only what is new.
func TestGitHostFetch(t *testing.T) {
	for _, old := range []bool{false, true} {
		world := newTestGitHostWorld(t, "acme/app.git")
		world.args.Address, world.server.oldProtocol = "git@code.example:acme/app.git", old
		dir := filepath.Join(world.server.root, "acme/app.git")
		gitStock(t, dir, "config", "uploadpack.allowFilter", "true")
		source := newTestGitHostSource(t)
		source.write("README.md", "one\n")
		first := source.commit("First")
		source.write("README.md", "two\n")
		second := source.commit("Second")
		gitStock(t, dir, "fetch", "-q", source.dir, "main:main", first+":refs/tags/v1", first+":refs/pull/1/head")
		target := t.TempDir()
		gitStock(t, target, "init", "-q", "--bare")
		fetch := func(want *gitHostWant, named func(EvsGitOid) bool) (*gitHostFetched, string, error) {
			kinds := ""
			fetched, err := gitHostFetch(context.Background(), world.args, func(listed *gitHostRefs) (*gitHostWant, error) {
				if listed.v2 == old || listed.Head != "refs/heads/main" || len(listed.Refs) != 2 || listed.Oid("refs/heads/main").String() != second {
					t.Fatalf("old %v: %+v", old, listed)
				}
				return want, nil
			}, named, func(pack io.Reader, fetched *gitHostFetched) error {
				content, err := io.ReadAll(pack)
				if err != nil {
					return err
				}
				kinds = testGitHostUnpack(t, target, content)
				return nil
			})
			return fetched, kinds, err
		}
		fetched, kinds, err := fetch(&gitHostWant{Refs: []string{"refs/heads/main", "refs/tags/v1"}, WithoutFiles: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if fetched.WithoutFiles == old || strings.Contains(kinds, "blob") != old || strings.Count(kinds, "commit") != 2 || strings.Count(kinds, "tree") != 2 {
			t.Fatalf("old %v: without files %v, %q", old, fetched.WithoutFiles, kinds)
		}
		// the files, by an id a tree of the history names, and never by another
		blobText := strings.TrimSpace(gitStock(t, dir, "rev-parse", "main:README.md"))
		blob, err := evsGitOidDecodeHex([]byte(blobText))
		if err != nil {
			t.Fatal(err)
		}
		_, kinds, err = fetch(&gitHostWant{Files: []EvsGitOid{blob}}, func(oid EvsGitOid) bool { return oid == blob })
		if old != errors.Is(err, ErrGitHostProtocol) || !old && (err != nil || strings.Count(kinds, "blob") != 1) {
			t.Fatalf("old %v: %q, %v", old, kinds, err)
		}
		// what is here already isn't asked for, and nothing new brings no pack
		have, err := evsGitOidDecodeHex([]byte(second))
		if err != nil {
			t.Fatal(err)
		}
		fetched, kinds, err = fetch(&gitHostWant{Refs: []string{"refs/heads/main"}, Have: []EvsGitOid{have}}, nil)
		if err != nil || len(fetched.Oids) != 0 || kinds != "" {
			t.Fatalf("old %v: %+v, %q, %v", old, fetched, kinds, err)
		}
	}
}

// Nothing but what the host listed for this repository, and files its commits name, is ever asked for: a private
// fork's commit in the same store, a pull request's, a ref that isn't there. The host never hears of them.
func TestGitHostFetchUnlisted(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	world.args.Address = "git@code.example:acme/app.git"
	dir := filepath.Join(world.server.root, "acme/app.git")
	source := newTestGitHostSource(t)
	first := source.commit("First")
	hidden := source.commit("A private fork's")
	gitStock(t, dir, "fetch", "-q", source.dir, first+":refs/heads/main", hidden+":refs/pull/1/head")
	oid, err := evsGitOidDecodeHex([]byte(hidden))
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range []struct {
		want *gitHostWant
		err  error
	}{
		{want: &gitHostWant{Refs: []string{"refs/pull/1/head"}}, err: ErrGitHostNoRef},
		{want: &gitHostWant{Refs: []string{"refs/heads/other"}}, err: ErrGitHostNoRef},
		{want: &gitHostWant{Refs: []string{hidden}}, err: ErrGitHostNoRef},
		{want: &gitHostWant{Files: []EvsGitOid{oid}}, err: ErrGitHostUnlisted},
		{want: &gitHostWant{Files: []EvsGitOid{oid}, Refs: []string{"refs/heads/main"}}, err: ErrGitHostProtocol},
	} {
		_, err := gitHostFetch(context.Background(), world.args, func(*gitHostRefs) (*gitHostWant, error) { return vector.want, nil },
			func(asked EvsGitOid) bool { return false }, func(pack io.Reader, fetched *gitHostFetched) error {
				t.Errorf("%+v brought a pack", vector.want)
				return nil
			})
		if !errors.Is(err, vector.err) {
			t.Errorf("%+v: %v", vector.want, err)
		}
	}
}

// A transfer past the limit ends there, one that breaks off is no whole one, and a caller's own refusal is its own.
func TestGitHostFetchBounds(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	world.args.Address = "git@code.example:acme/app.git"
	source := newTestGitHostSource(t)
	source.write("noise", strings.Repeat("0123456789abcdef", 64))
	source.commit("First")
	gitStock(t, filepath.Join(world.server.root, "acme/app.git"), "fetch", "-q", source.dir, "main:main")
	fetch := func(take func(pack io.Reader, fetched *gitHostFetched) error) error {
		_, err := gitHostFetch(context.Background(), world.args, func(*gitHostRefs) (*gitHostWant, error) {
			return &gitHostWant{Refs: []string{"refs/heads/main"}}, nil
		}, nil, take)
		return err
	}
	drain := func(pack io.Reader, fetched *gitHostFetched) error {
		_, err := io.Copy(io.Discard, pack)
		return err
	}
	if err := fetch(drain); err != nil {
		t.Fatal(err)
	}
	broken := errors.New("a pack that doesn't read")
	if err := fetch(func(io.Reader, *gitHostFetched) error { return broken }); !errors.Is(err, broken) {
		t.Fatal(err)
	}
	if err := fetch(func(pack io.Reader, fetched *gitHostFetched) error {
		world.server.hangUp()
		return drain(pack, fetched)
	}); err != nil && !errors.Is(err, ErrGitHostUnreachable) {
		t.Fatal(err)
	}
	world.args.Settings.TransferByteCount = 100
	if err := fetch(drain); !errors.Is(err, ErrGitHostTooBig) {
		t.Fatal(err)
	}
}

// What a fetch says to a host, to the byte, and what of a host's answers begins a pack.
func TestGitHostFetchPackets(t *testing.T) {
	one, two := EvsGitOid{0x11}, EvsGitOid{0x22}
	out := &bytes.Buffer{}
	listed := &gitHostRefs{v2: true, capabilities: []string{"fetch=shallow filter", "object-format=sha1"}}
	if err := gitHostAskV2(out, listed, &gitHostFetched{Oids: []EvsGitOid{one}, WithoutFiles: true}, []EvsGitOid{two}); err != nil {
		t.Fatal(err)
	}
	want := testGitHostPacket("command=fetch\n") + testGitHostPacket("object-format=sha1\n") + "0001" + testGitHostPacket("ofs-delta\n") + testGitHostPacket("no-progress\n") +
		testGitHostPacket("filter blob:none\n") + testGitHostPacket("want "+one.String()+"\n") + testGitHostPacket("have "+two.String()+"\n") + testGitHostPacket("done\n") + "0000"
	if out.String() != want {
		t.Errorf("version 2: %q", out)
	}
	out.Reset()
	listed = &gitHostRefs{capabilities: []string{"side-band-64k", "ofs-delta", "multi_ack", "thin-pack"}}
	if err := gitHostAskV0(out, listed, &gitHostFetched{Oids: []EvsGitOid{one, two}}, []EvsGitOid{two}); err != nil {
		t.Fatal(err)
	}
	want = testGitHostPacket("want "+one.String()+" side-band-64k ofs-delta\n") + testGitHostPacket("want "+two.String()+"\n") + "0000" + testGitHostPacket("have "+two.String()+"\n") + testGitHostPacket("done\n")
	if out.String() != want {
		t.Errorf("version 0: %q", out)
	}
	if err := gitHostAskV0(out, &gitHostRefs{}, &gitHostFetched{Oids: []EvsGitOid{one}}, nil); !errors.Is(err, ErrGitHostProtocol) {
		t.Errorf("a host with no side band: %v", err)
	}
	refused := &GitHostRefusedError{}
	for _, vector := range []struct {
		answer string
		v2     bool
		is     func(err error) bool
	}{
		{answer: testGitHostPacket("NAK\n"), v2: false, is: func(err error) bool { return err == nil }},
		{answer: testGitHostPacket("ACK " + one.String() + "\n"), v2: false, is: func(err error) bool { return err == nil }},
		{answer: testGitHostPacket("packfile\n"), v2: true, is: func(err error) bool { return err == nil }},
		{answer: testGitHostPacket("shallow-info\n") + testGitHostPacket("shallow "+one.String()) + "0001" + testGitHostPacket("packfile\n"), v2: true, is: func(err error) bool { return err == nil }},
		{answer: testGitHostPacket("packfile-uris\n") + testGitHostPacket(one.String()+" https://files.example/x") + "0001" + testGitHostPacket("packfile\n"), v2: true, is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		{answer: testGitHostPacket("NAK\n"), v2: true, is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		{answer: testGitHostPacket("packfile\n"), v2: false, is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		{answer: "0000", v2: true, is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		{answer: "0001", v2: false, is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		{answer: "", v2: true, is: func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		{answer: testGitHostPacket("ERR upload-pack: not our ref"), v2: false, is: func(err error) bool { return errors.As(err, &refused) }},
	} {
		if err := newGitHostPacketReader(strings.NewReader(vector.answer), DefaultGitHostSettings()).untilPack(vector.v2); !vector.is(err) {
			t.Errorf("version 2 %v, %q: %v", vector.v2, vector.answer, err)
		}
	}
	if refused.Words != "upload-pack: not our ref" {
		t.Errorf("%q", refused.Words)
	}
}
