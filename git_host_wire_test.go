//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

// A packet as a host sends it.
func testGitHostPacket(payload string) string {
	return fmt.Sprintf("%04x%s", len(payload)+4, payload)
}

// A list reads as a host gives it: branches and tags alone, its default branch, what it can do.
func TestGitHostRefs(t *testing.T) {
	oid := func(digit string) string { return strings.Repeat(digit, 40) }
	list := testGitHostPacket(oid("1")+" HEAD\x00side-band-64k symref=HEAD:refs/heads/main object-format=sha1\n") +
		testGitHostPacket(oid("1")+" refs/heads/main\n") + testGitHostPacket(oid("3")+" refs/pull/7/head\n") +
		testGitHostPacket(oid("2")+" refs/tags/v1\n") + testGitHostPacket(oid("1")+" refs/tags/v1^{}\n") +
		testGitHostPacket(oid("6")+" refs/heads/a..b\n") + testGitHostPacket(oid("0")+" refs/heads/zero\n") +
		testGitHostPacket(oid("4")+" .have\n") + testGitHostPacket(oid("5")+" .have\n") + testGitHostPacket("shallow "+oid("1")) + "0000"
	listed, err := newGitHostPacketReader(strings.NewReader(list), DefaultGitHostSettings()).refs()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Refs) != 2 || listed.Head != "refs/heads/main" || !listed.can("side-band-64k") || listed.can("atomic") ||
		listed.Oid("refs/heads/main").String() != oid("1") || listed.Oid("refs/tags/v1").String() != oid("2") || listed.Oid("refs/pull/7/head") != nil {
		t.Fatalf("%+v", listed)
	}
	empty := testGitHostPacket(oid("0")+" capabilities^{}\x00report-status") + "0000"
	if listed, err := newGitHostPacketReader(strings.NewReader(empty), DefaultGitHostSettings()).refs(); err != nil || len(listed.Refs) != 0 || !listed.can("report-status") {
		t.Fatalf("%+v, %v", listed, err)
	}
}

// What isn't a list is refused, with nothing kept of it.
func TestGitHostRefsRefusals(t *testing.T) {
	settings := DefaultGitHostSettings()
	settings.RefCount, settings.RefByteCount = 3, 1000
	line := strings.Repeat("1", 40) + " refs/heads/main"
	many := testGitHostPacket(line + "\x00")
	for at := range 5 {
		many += testGitHostPacket(fmt.Sprintf("%s%d", line, at))
	}
	refused := &GitHostRefusedError{}
	for name, vector := range map[string]struct {
		list string
		is   func(err error) bool
	}{
		"nothing":            {list: "", is: func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		"half a list":        {list: testGitHostPacket(line + "\x00"), is: func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		"half a packet":      {list: "0040" + line, is: func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
		"words for a length": {list: "What", is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"a length of 1":      {list: "0001", is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"a length too long":  {list: "fff1" + strings.Repeat("x", 0xfff1), is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"no capabilities":    {list: testGitHostPacket(line) + "0000", is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"one ref twice":      {list: testGitHostPacket(line+"\x00") + testGitHostPacket(line) + "0000", is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"no oid":             {list: testGitHostPacket("main refs/heads/main\x00") + "0000", is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"another hash":       {list: testGitHostPacket(line+"\x00object-format=sha256") + "0000", is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"too many":           {list: many + "0000", is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"too long":           {list: testGitHostPacket(line+"\x00"+strings.Repeat("a ", 600)) + "0000", is: func(err error) bool { return errors.Is(err, ErrGitHostProtocol) }},
		"the host's refusal": {list: testGitHostPacket("ERR access\x1b denied"), is: func(err error) bool { return errors.As(err, &refused) && refused.Words == "access? denied" }},
	} {
		if listed, err := newGitHostPacketReader(strings.NewReader(vector.list), settings).refs(); listed != nil || !vector.is(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What a host says it can do by version 2 is held to its bytes, packets of nothing among them: a host that never ends it
// is refused, and nothing is asked of it.
func TestGitHostUploadRefsBounds(t *testing.T) {
	settings := DefaultGitHostSettings()
	settings.CapabilityByteCount = 1000
	opening := testGitHostPacket(gitHostVersion2)
	for name, endless := range map[string]string{"packets of nothing": "0004", "lines": testGitHostPacket("fetch=shallow\n")} {
		sent, asked := &io.LimitedReader{R: testGitHostEndless(endless), N: 1 << 20}, &bytes.Buffer{}
		listed, err := newGitHostPacketReader(io.MultiReader(strings.NewReader(opening), sent), settings).uploadRefs(asked)
		if listed != nil || !errors.Is(err, ErrGitHostProtocol) || asked.Len() != 0 {
			t.Errorf("%s without end: %v, asked %q", name, err, asked)
		}
	}
	short := opening + testGitHostPacket("fetch=shallow\n") + "0000" + testGitHostPacket(strings.Repeat("1", 40)+" refs/heads/main\n") + "0000"
	if listed, err := newGitHostPacketReader(strings.NewReader(short), settings).uploadRefs(io.Discard); err != nil || !listed.v2 || len(listed.Refs) != 1 {
		t.Errorf("a host that ends it: %+v, %v", listed, err)
	}
}

// Text said over and over.
type testGitHostEndless string

func (self testGitHostEndless) Read(p []byte) (int, error) {
	if len(p) < len(self) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, strings.Repeat(string(self), len(p)/len(self))), nil
}

// An answer to a push proves what it says of every ref, or nothing.
func TestGitHostReadReport(t *testing.T) {
	push := &GitHostPush{Updates: []GitHostRefUpdate{{Ref: "refs/tags/v1"}, {Ref: "refs/tags/v2"}}}
	for _, vector := range []struct {
		lines   []string
		refused string
		proven  bool
	}{
		{lines: []string{"unpack ok\n", "ok refs/tags/v1\n", "ok refs/tags/v2\n"}, refused: "", proven: true},
		{lines: []string{"unpack ok\n", "ng refs/tags/v1 hook declined\n", "ng refs/tags/v2 hook declined\n"}, refused: "hook declined", proven: true},
		{lines: []string{"unpack index-pack abnormal exit\n", "ng refs/tags/v1 unpacker error\n", "ng refs/tags/v2 unpacker error\n"}, refused: "index-pack abnormal exit; unpacker error", proven: true},
		{lines: []string{"unpack ok\n", "ng refs/tags/v1\n", "ng refs/tags/v2\n"}, refused: "no reason given", proven: true},
		{lines: []string{"unpack ok\n", "ok refs/tags/v1\n"}, refused: "", proven: false},
		{lines: []string{"unpack ok\n", "ok refs/tags/v1\n", "ok refs/tags/v1\n"}, refused: "", proven: false},
		{lines: []string{"unpack ok\n", "ok refs/tags/v1\n", "ok refs/tags/v2\n", "ok refs/tags/v3\n"}, refused: "", proven: false},
		{lines: []string{"unpack ok\n", "ok refs/tags/v1\n", "ng refs/tags/v2 no\n"}, refused: "", proven: false},
		{lines: []string{"unpack no\n", "ok refs/tags/v1\n", "ok refs/tags/v2\n"}, refused: "", proven: false},
		{lines: []string{"ok refs/tags/v1\n", "ok refs/tags/v2\n"}, refused: "", proven: false},
		{lines: []string{"unpack ok\n", "maybe refs/tags/v1\n", "ok refs/tags/v2\n"}, refused: "", proven: false},
		{lines: nil, refused: "", proven: false},
	} {
		report := ""
		for _, line := range vector.lines {
			report += testGitHostPacket(line)
		}
		report += "0000"
		// a report in two packets of the first band, the host's progress between them
		half := len(report) / 2
		banded := testGitHostPacket("\x01"+report[:half]) + testGitHostPacket("\x02working\x1b") + testGitHostPacket("\x01"+report[half:]) + "0000"
		for _, sent := range []string{report, banded} {
			messages := &bytes.Buffer{}
			refused, err := gitHostReadReport(newGitHostPacketReader(strings.NewReader(sent), DefaultGitHostSettings()), messages, sent == banded, push)
			if (err == nil) != vector.proven || refused != vector.refused {
				t.Errorf("%q: %q, %v", vector.lines, refused, err)
			}
			if sent == banded && vector.proven && messages.String() != "working\x1b" {
				t.Errorf("%q: the progress reads %q", vector.lines, messages.String())
			}
			// cut anywhere, it proves nothing
			if vector.proven {
				for cut := range len(sent) - 4 {
					if _, err := gitHostReadReport(newGitHostPacketReader(strings.NewReader(sent[:cut]), DefaultGitHostSettings()), io.Discard, sent == banded, push); err == nil {
						t.Fatalf("%q cut at %d proves something", vector.lines, cut)
					}
				}
			}
		}
	}
}

// Whatever a host sends, reading its list ends without holding more than the bounds, and every ref kept is one git
// would keep.
func FuzzGitHostRefs(f *testing.F) {
	line := strings.Repeat("1", 40) + " refs/heads/main"
	for _, list := range []string{testGitHostPacket(line+"\x00symref=HEAD:refs/heads/main") + testGitHostPacket(line+"2") + "0000", "0000", "0004", "ERR"} {
		f.Add([]byte(list))
	}
	settings := DefaultGitHostSettings()
	settings.RefCount, settings.RefByteCount = 8, 4096
	f.Fuzz(func(t *testing.T, list []byte) {
		listed, err := newGitHostPacketReader(bytes.NewReader(list), settings).refs()
		if err != nil {
			return
		}
		if settings.RefCount+1 < len(listed.Refs) {
			t.Fatalf("%d refs", len(listed.Refs))
		}
		names := []string{}
		for _, ref := range listed.Refs {
			if GitCheckRefName(ref.Name) != nil || slices.Contains(names, ref.Name) || ref.Oid == (EvsGitOid{}) {
				t.Fatalf("%+v", ref)
			}
			names = append(names, ref.Name)
		}
		if listed.Head != "" && !slices.Contains(names, listed.Head) {
			t.Fatalf("the default branch %q isn't listed", listed.Head)
		}
	})
}
