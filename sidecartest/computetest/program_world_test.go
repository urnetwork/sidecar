//go:build !ios_extension && !sidecar_http

package computetest

import (
	"archive/tar"
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A small archive with what HostileProgramArchives breaks.
func testProgramArchive(t *testing.T) []byte {
	t.Helper()
	members := []*ProgramArchiveMember{}
	for _, file := range []struct{ name, text string }{
		{"agentx.json", `{"format":1}`}, {"graph.json", `{"agents":["alpha"]}`}, {"agents/alpha.json", `{}`}, {"agents/alpha.md", "Read the list."},
	} {
		members = append(members, &ProgramArchiveMember{Data: []byte(file.text),
			Header: &tar.Header{Name: file.name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(file.text)), Format: tar.FormatPAX}})
	}
	data, err := WriteProgramArchive(members)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Each hostile archive keeps the valid one's members in order and differs by its one broken rule, so what an importer
// refuses is that rule.
func TestHostileProgramArchivesBreakOneRuleEach(t *testing.T) {
	const bombByteCount = 4 * 1024 * 1024
	valid := testProgramArchive(t)
	before, err := ReadProgramArchive(valid)
	if err != nil {
		t.Fatal(err)
	}
	archives, err := HostileProgramArchives(valid, t.TempDir(), bombByteCount)
	if err != nil {
		t.Fatal(err)
	}
	if len(archives) != 10 {
		t.Fatalf("%d hostile archives, want 10", len(archives))
	}
	names := []string{}
	for _, archive := range archives {
		names = append(names, archive.Name)
		after, err := ReadProgramArchive(archive.Data)
		if err != nil {
			t.Fatalf("%s: %v", archive.Name, err)
		}
		changedCount := 0
		for i, member := range before {
			if after[i].Header.Name != member.Header.Name {
				t.Fatalf("%s: member %d is %s", archive.Name, i, after[i].Header.Name)
			}
			if !bytes.Equal(after[i].Data, member.Data) {
				changedCount += 1
			}
		}
		if changedCount+len(after)-len(before) != 1 {
			t.Fatalf("%s breaks %d rules", archive.Name, changedCount+len(after)-len(before))
		}
		if archive.Refusal == "" || 256*1024 < len(archive.Data) {
			t.Fatalf("%s: refusal %q, %d bytes", archive.Name, archive.Refusal, len(archive.Data))
		}
	}
	slices.Sort(names)
	if len(slices.Compact(names)) != len(archives) {
		t.Fatal("two hostile archives have one name")
	}
}

// A session as Pi writes it reads back as a tree; a missing parent, a repeated id, another version and a torn line do
// not.
func TestReadPiSessionHoldsTheFormat(t *testing.T) {
	const header = `{"type":"session","version":3,"id":"run","timestamp":"2027-01-02T03:04:05.000Z","cwd":"/work"}`
	const first = `{"type":"message","id":"a","parentId":null,"timestamp":"2027-01-02T03:04:06.000Z","message":{"role":"user","content":"Count the rows."}}`
	const second = `{"type":"message","id":"b","parentId":"a","timestamp":"2027-01-02T03:04:07.000Z","message":{"role":"assistant","content":[{"type":"thinking","thinking":"two"},{"type":"text","text":"Two rows."}]}}`
	session, err := ReadPiSession([]byte(header + "\n" + first + "\n" + second + "\n"))
	if err != nil || session.Id != "run" || len(session.Entries) != 2 || session.Entries[1].ParentId != "a" ||
		session.Entries[0].Text != "Count the rows." || session.Entries[1].Role != "assistant" || session.Entries[1].Text != "Two rows." {
		t.Fatalf("%+v, %v", session, err)
	}
	const custom = `{"type":"custom_message","id":"c","parentId":null,"timestamp":"2027-01-02T03:04:06.000Z","customType":"note","content":"Count them.","display":true}`
	if session, err := ReadPiSession([]byte(header + "\n" + custom + "\n")); err != nil || len(session.Entries) != 1 ||
		session.Entries[0].CustomType != "note" || session.Entries[0].Text != "Count them." || session.Entries[0].Role != "" {
		t.Fatalf("a custom message: %+v, %v", session, err)
	}
	for name, text := range map[string]string{
		"a missing parent": header + "\n" + second + "\n",
		"a repeated id":    header + "\n" + first + "\n" + first + "\n",
		"another version":  `{"type":"session","version":2,"id":"run","timestamp":"2027-01-02T03:04:05Z"}` + "\n" + first + "\n",
		"a torn line":      header + "\n" + first[:40],
		"no header":        first + "\n",
		"no custom type":   header + "\n" + strings.Replace(custom, `"customType":"note",`, "", 1) + "\n",
	} {
		if _, err := ReadPiSession([]byte(text)); !errors.Is(err, ErrProgramWorld) {
			t.Errorf("%s read as a session: %v", name, err)
		}
	}
}
