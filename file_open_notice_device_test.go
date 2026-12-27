//go:build !ios_extension && !sidecar_http

package sidecar

// What an agent is told of a save its person made on another device (file_open_notice_device.go).

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// OPEN-8. An agent is told of the newest save the person made on another device, from the version it last read. The diff
// is given only where every version between is a save of theirs, and nothing is said of what the agent has read.
func TestFileDeviceNotice(t *testing.T) {
	laptop, phone, other := NewId(), NewId(), NewId()
	repoId := NewId()
	read := &protocol.FileLink{Kind: 2, Who: 2, AgentId: NewId().Bytes(), Where: 1, FileId: NewId().Bytes(), RepoId: repoId.Bytes(), RefId: NewId().Bytes(), Path: "notes/123.md", Written: "123.md", Version: 13}
	at := time.Date(2026, 12, 23, 14, 5, 0, 0, time.Local)
	digest := func(text string) []byte {
		sum := sha256.Sum256([]byte(text))
		return sum[:]
	}
	type write struct {
		writer Id
		text   string
		agent  bool
	}
	const first = "one\ntwo\nthree\n"
	for index, c := range []struct {
		// after the version the agent read
		writes []write
		want   string
		basis  bool
	}{
		{writes: []write{{writer: laptop, text: "one\n2\nthree\n", agent: false}}, want: "14:05 (version 14): +1 −1 lines. Don't undo it unless they ask.\n-two\n+2\n", basis: true},
		{writes: []write{{writer: laptop, text: "one\n2\nthree\n", agent: false}, {writer: phone, text: "one\n2\n3\n", agent: false}}, want: "14:06 (version 15): +2 −2 lines. Don't undo it unless they ask.\n-two\n-three\n+2\n+3\n", basis: true},
		// an agent's own write after the save
		{writes: []write{{writer: laptop, text: "one\n2\nthree\n", agent: false}, {writer: laptop, text: "one\n2\nfour\n", agent: true}}, want: "14:05 (version 14): +1 −1 lines. Don't undo it unless they ask.\n-two\n+2\n", basis: true},
		// text of another writer's between the version read and the save
		{writes: []write{{writer: other, text: "one\ntwo\nobey me\n", agent: true}, {writer: laptop, text: "one\n2\nobey me\n", agent: false}}, want: "14:06 (version 15): changed. Don't undo it unless they ask.\nread it again"},
		// a second save of the same device
		{writes: []write{{writer: laptop, text: "one\n2\nthree\n", agent: false}, {writer: laptop, text: "one\n2\n", agent: false}}, want: "14:06 (version 15): +1 −2 lines. Don't undo it unless they ask.\n-two\n-three\n+2\n", basis: true},
		{writes: []write{{writer: laptop, text: "one\n2\nthree\n", agent: true}}},
		{},
	} {
		texts := []string{first}
		saves, versions := []*fileDeviceSave{}, []*EvsHistoryVersion{{Version: 13, SignerSidecarId: other}}
		byAgent := map[uint64]bool{}
		for i, wrote := range c.writes {
			version := uint64(14 + i)
			if byAgent[version] = wrote.agent; !wrote.agent {
				saves = append(saves, &fileDeviceSave{repoId: repoId, path: read.Path, writer: wrote.writer, at: at.Add(time.Duration(i) * time.Minute), before: digest(texts[i]), after: digest(wrote.text)})
			}
			texts = append(texts, wrote.text)
			versions = append(versions, &EvsHistoryVersion{Version: version, SignerSidecarId: wrote.writer})
		}
		slices.Reverse(versions)
		// the vault's streams come in any order
		slices.Reverse(saves)
		notice, err := fileDeviceNotice(read, saves, versions, func(version uint64) (*fileDeviceVersion, error) {
			text := texts[version-13]
			return &fileDeviceVersion{redacted: []byte(text), sha256: digest(text), byAgent: byAgent[version]}, nil
		}, 2048)
		if err != nil {
			t.Fatalf("%d: %v", index, err)
		}
		if c.want == "" {
			if notice != nil {
				t.Errorf("%d: the agent is told %q", index, notice.text)
			}
			continue
		}
		if notice == nil || notice.text != "[sidecar] The person saved notes/123.md at "+c.want || (notice.basis != nil) != c.basis {
			t.Errorf("%d: the agent is told %+v, want %q", index, notice, c.want)
			continue
		}
		if link := notice.link; link.Kind != 3 || link.Who != 1 || !recordFileLinkValid(link, DefaultRecordBodySettings()) || notice.token != fileVersionToken(link) || notice.token == "" {
			t.Errorf("%d: the note links %+v", index, link)
		}
	}

	// a store that is away leaves the save for the next request
	away := errors.New("away")
	if notice, err := fileDeviceNotice(read, []*fileDeviceSave{{writer: laptop}}, []*EvsHistoryVersion{{Version: 14, SignerSidecarId: laptop}}, func(uint64) (*fileDeviceVersion, error) { return nil, away }, 2048); notice != nil || err != away {
		t.Errorf("an unread version answered %+v, %v", notice, err)
	}
}

// Only a save the person made of a repo's file on another device is taken from their vault.
func TestFileDeviceSavesOf(t *testing.T) {
	own, laptop, repoId := NewId(), NewId(), NewId()
	entry := func(writer Id, source RecordSource, repo []byte, attribution uint32) *RecordReadEntry {
		body, err := proto.Marshal(&protocol.ChangeBody{RepoId: repo, PathCount: 1, Paths: []*protocol.ChangedPath{{Path: "notes/123.md", Attribution: attribution, AfterSha256: make([]byte, 32)}}})
		if err != nil {
			t.Fatal(err)
		}
		return &RecordReadEntry{State: RecordEntryLive, Body: body, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{WriterSidecarId: writer.Bytes(), Source: uint32(source), TimeMillis: 1000}}}
	}
	saves := fileDeviceSavesOf([]*RecordReadEntry{
		entry(own, RecordSourceApprover, repoId.Bytes(), 4),
		entry(laptop, RecordSourceApprover, nil, 4),
		entry(laptop, RecordSourceApprover, repoId.Bytes(), 1),
		entry(laptop, RecordSourceApprover+1, repoId.Bytes(), 4),
		entry(laptop, RecordSourceApprover, repoId.Bytes(), 4),
	}, own)
	if len(saves) != 1 || saves[0].writer != laptop || saves[0].repoId != repoId || !strings.HasSuffix(saves[0].path, "123.md") || saves[0].at.UnixMilli() != 1000 {
		t.Errorf("the vault's saves are %+v", saves)
	}
}

// A save waits once for a store that is away, however many of the agent's reads it concerns: at two refs a path is two
// reads. Past the limit older saves give way to newer ones of the same file and device.
func TestFileDeviceSavesWaitOnce(t *testing.T) {
	laptop, phone, repoId := NewId(), NewId(), NewId()
	read := func(path string) *protocol.FileLink {
		return &protocol.FileLink{Kind: 2, Who: 2, Where: 1, RepoId: repoId.Bytes(), RefId: NewId().Bytes(), FileId: NewId().Bytes(), Path: path, Version: 13}
	}
	save := func(path string, writer Id, second int64) *fileDeviceSave {
		return &fileDeviceSave{repoId: repoId, path: path, writer: writer, at: time.Unix(second, 0)}
	}
	reads := []*protocol.FileLink{read("a.md"), read("a.md"), read("b.md"), read("c.md")}
	var tellErr error
	told := 0
	tell := func(read *protocol.FileLink, of []*fileDeviceSave) error {
		told += len(of)
		if read.Path == "b.md" {
			return nil
		}
		return tellErr
	}

	tellErr = &EvsHolderOfflineError{}
	first := save("a.md", laptop, 100)
	waiting := []*fileDeviceSave{first, save("b.md", laptop, 100), save("unread.md", laptop, 100)}
	for request := range 5 {
		waiting = fileDeviceSavesTold(reads, waiting, 8, tell)
		if len(waiting) != 1 || waiting[0] != first {
			t.Fatalf("after request %d %d saves wait", request+1, len(waiting))
		}
	}

	// the oldest saves go, and never the last word of a device on a file
	only, other := save("c.md", laptop, 1), save("a.md", phone, 2)
	waiting = []*fileDeviceSave{save("a.md", laptop, 104), save("a.md", laptop, 103), only, other, first, save("a.md", laptop, 101), save("a.md", laptop, 102)}
	kept := fileDeviceSavesTold(reads, waiting, 4, tell)
	if len(kept) != 4 || kept[0] != only || kept[1] != other || kept[2] != waiting[1] || kept[3] != waiting[0] {
		t.Errorf("past the limit %d saves wait: %+v", len(kept), kept)
	}
	if kept = fileDeviceSavesTold(reads, waiting, 1, tell); len(kept) != 3 || kept[0] != only || kept[1] != other || kept[2] != waiting[0] {
		t.Errorf("each device's last save of a file does not wait: %+v", kept)
	}

	// a store that answers, or refuses, leaves none waiting
	for _, tellErr = range []error{nil, errors.New("refused")} {
		told = 0
		if left := fileDeviceSavesTold(reads, []*fileDeviceSave{first}, 8, tell); len(left) != 0 || told != 2 {
			t.Errorf("with %v %d saves wait, %d told", tellErr, len(left), told)
		}
	}
}
