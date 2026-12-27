//go:build !ios_extension && !sidecar_http

// The .agentx archives and Pi sessions the Programs tests read and break (DESIGN-COMPUTE §18's Programs row, §29.7 to
// §29.9; CTEST-M13-08). Both halves are written apart from the product's reader and writer, so a mistake the two share
// cannot pass here:
//
//	HostileProgramArchives  one real export, taken apart and written again with one rule broken in each: an absolute
//	                        path, "..", a symbolic and a hard link, a device, a pipe, a repeated name, a name outside
//	                        NFC, a member whose hash is not the manifest's, and a member that expands past the cap
//	ReadProgramArchive      an archive's members, for a test that reads what an export wrote
//	ReadPiSession           a session file as Pi reads its format 3: the header line, then a tree of entries

package computetest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// A test's archive or session is not what it says it is.
var ErrProgramWorld = errors.New("computetest: not a program archive or Pi session")

// The most bytes ReadProgramArchive expands: a test's own export, far below the product's cap.
const programArchiveMaxByteCount = 64 * 1024 * 1024

// One member of an archive as it is written.
type ProgramArchiveMember struct {
	Header *tar.Header
	Data   []byte
}

// One archive an importer must refuse.
type HostileProgramArchive struct {
	// What is wrong with it, for a test's words.
	Name string
	Data []byte
	// The rule the product's reader names in its refusal.
	Refusal string
}

// The members of a gzip tar, in order.
func ReadProgramArchive(data []byte) ([]*ProgramArchiveMember, error) {
	expanded, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProgramWorld, err)
	}
	defer expanded.Close()
	reader := tar.NewReader(io.LimitReader(expanded, programArchiveMaxByteCount))
	members := []*ProgramArchiveMember{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return members, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrProgramWorld, err)
		}
		content, err := io.ReadAll(reader)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrProgramWorld, err)
		}
		members = append(members, &ProgramArchiveMember{Header: header, Data: content})
	}
}

// The gzip tar of members, their headers as given.
func WriteProgramArchive(members []*ProgramArchiveMember) ([]byte, error) {
	return writeProgramArchive(members, 0)
}

// The archive of members, and after them one session member of zeroByteCount zeros where that is positive.
func writeProgramArchive(members []*ProgramArchiveMember, zeroByteCount int64) ([]byte, error) {
	var data bytes.Buffer
	compressed, err := gzip.NewWriterLevel(&data, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	writer := tar.NewWriter(compressed)
	for _, member := range members {
		if err := writer.WriteHeader(member.Header); err != nil {
			return nil, err
		}
		if _, err := writer.Write(member.Data); err != nil {
			return nil, err
		}
	}
	if 0 < zeroByteCount {
		header := &tar.Header{Name: "sessions/bomb.jsonl", Typeflag: tar.TypeReg, Mode: 0o600, Size: zeroByteCount, Format: tar.FormatPAX}
		if err := writer.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := io.Copy(writer, io.LimitReader(programZeros{}, zeroByteCount)); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	if err := compressed.Close(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

// Endless zeros, the bomb's payload.
type programZeros struct{}

// See io.Reader.
func (programZeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// The archives an importer refuses, each the valid archive with one rule broken. escape is a directory of the test's
// own that the paths and links reach for, so a reader that wrote anywhere would write there. bombByteCount is what the
// bomb expands to, which the test puts past the importer's cap.
func HostileProgramArchives(valid []byte, escape string, bombByteCount int64) ([]*HostileProgramArchive, error) {
	members, err := ReadProgramArchive(valid)
	if err != nil {
		return nil, err
	}
	instructions := slices.IndexFunc(members, func(member *ProgramArchiveMember) bool {
		return strings.HasPrefix(member.Header.Name, "agents/") && strings.HasSuffix(member.Header.Name, ".md") && len(member.Data) != 0
	})
	graph := slices.IndexFunc(members, func(member *ProgramArchiveMember) bool { return member.Header.Name == "graph.json" })
	if instructions < 0 || graph < 0 || !strings.HasPrefix(escape, "/") {
		return nil, fmt.Errorf("%w: the valid archive needs an agent's instructions and a graph, and escape an absolute path", ErrProgramWorld)
	}
	payload := []byte("{}\n")
	added := func(name string, kind byte, link string) []*ProgramArchiveMember {
		member := &ProgramArchiveMember{Header: &tar.Header{Name: name, Typeflag: kind, Linkname: link, Mode: 0o600, Format: tar.FormatPAX}}
		if kind == tar.TypeReg {
			member.Header.Size = int64(len(payload))
			member.Data = payload
		}
		return append(slices.Clone(members), member)
	}
	altered := slices.Clone(members)
	flipped := bytes.Clone(altered[instructions].Data)
	flipped[0] ^= 1
	altered[instructions] = &ProgramArchiveMember{Header: altered[instructions].Header, Data: flipped}

	cases := []struct {
		name    string
		members []*ProgramArchiveMember
		bomb    int64
		refusal string
	}{
		{name: "an absolute path", members: added(escape+"/absolute.json", tar.TypeReg, ""), refusal: "unlisted archive file"},
		{name: "a path above the archive", members: added("agents/../../escape.md", tar.TypeReg, ""), refusal: "archive agent name"},
		{name: "a symbolic link", members: added("agents/link.md", tar.TypeSymlink, escape), refusal: "archive member type"},
		{name: "a hard link", members: added("agents/link.md", tar.TypeLink, "agentx.json"), refusal: "archive member type"},
		{name: "a character device", members: added("agents/device.md", tar.TypeChar, ""), refusal: "archive member type"},
		{name: "a pipe", members: added("agents/pipe.md", tar.TypeFifo, ""), refusal: "archive member type"},
		{name: "a repeated name", members: append(slices.Clone(members), members[graph]), refusal: "duplicate archive path"},
		{name: "a name outside NFC", members: added("agents/cafe\u0301.md", tar.TypeReg, ""), refusal: "archive path length or encoding"},
		{name: "a member the manifest's hash does not match", members: altered, refusal: "archive file digest"},
		{name: "a decompression bomb", members: members, bomb: bombByteCount, refusal: "expanded archive bytes"},
	}
	archives := []*HostileProgramArchive{}
	for _, hostile := range cases {
		data, err := writeProgramArchive(hostile.members, hostile.bomb)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", hostile.name, err)
		}
		archives = append(archives, &HostileProgramArchive{Name: hostile.name, Data: data, Refusal: hostile.refusal})
	}
	return archives, nil
}

// A Pi session file, format 3.
type PiSession struct {
	Id string
	// In file order.
	Entries []*PiSessionEntry
}

// One entry of a session's tree.
type PiSessionEntry struct {
	Id string
	// "" at a root.
	ParentId string
	Type     string
	// A message entry's role, "" for another type's.
	Role string
	// A custom_message entry's customType, "" for another type's.
	CustomType string
	// A message entry's text parts joined, or a custom_message entry's content.
	Text string
}

// Reads data as Pi opens a session file: one JSON object a line, a session header of version 3 first, then entries,
// each with an id no other has, a time, and a parent the file already gave.
func ReadPiSession(data []byte) (*PiSession, error) {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	var header struct {
		Type      string `json:"type"`
		Version   int    `json:"version"`
		Id        string `json:"id"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &header); err != nil {
		return nil, fmt.Errorf("%w: the header: %w", ErrProgramWorld, err)
	}
	if header.Type != "session" || header.Version != 3 || header.Id == "" {
		return nil, fmt.Errorf("%w: a header of type %q, version %d", ErrProgramWorld, header.Type, header.Version)
	}
	if _, err := time.Parse(time.RFC3339, header.Timestamp); err != nil {
		return nil, fmt.Errorf("%w: the header's time: %w", ErrProgramWorld, err)
	}
	session := &PiSession{Id: header.Id}
	seen := map[string]bool{}
	for i, line := range lines[1:] {
		var entry struct {
			Type      string  `json:"type"`
			Id        string  `json:"id"`
			ParentId  *string `json:"parentId"`
			Timestamp string  `json:"timestamp"`
			Message   *struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"message"`
			CustomType string          `json:"customType"`
			Content    json.RawMessage `json:"content"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, fmt.Errorf("%w: line %d: %w", ErrProgramWorld, i+2, err)
		}
		if _, err := time.Parse(time.RFC3339, entry.Timestamp); err != nil {
			return nil, fmt.Errorf("%w: line %d's time: %w", ErrProgramWorld, i+2, err)
		}
		if entry.Type == "" || entry.Id == "" || seen[entry.Id] || entry.ParentId != nil && !seen[*entry.ParentId] ||
			(entry.Type == "message") != (entry.Message != nil) {
			return nil, fmt.Errorf("%w: line %d has no type, no message, a repeated id or a parent the file has not given", ErrProgramWorld, i+2)
		}
		seen[entry.Id] = true
		read := &PiSessionEntry{Id: entry.Id, Type: entry.Type}
		if entry.ParentId != nil {
			read.ParentId = *entry.ParentId
		}
		if entry.Message != nil {
			read.Role = entry.Message.Role
			text, err := piMessageText(entry.Message.Content)
			if err != nil || read.Role == "" {
				return nil, fmt.Errorf("%w: line %d's message: role %q, %v", ErrProgramWorld, i+2, read.Role, err)
			}
			read.Text = text
		}
		if entry.Type == "custom_message" {
			text, err := piMessageText(entry.Content)
			if err != nil || entry.CustomType == "" {
				return nil, fmt.Errorf("%w: line %d's custom message of type %q: %v", ErrProgramWorld, i+2, entry.CustomType, err)
			}
			read.CustomType, read.Text = entry.CustomType, text
		}
		session.Entries = append(session.Entries, read)
	}
	return session, nil
}

// A message's text: its content is a string, or parts of which the text ones are joined.
func piMessageText(content json.RawMessage) (string, error) {
	if len(content) == 0 {
		return "", nil
	}
	var text string
	if json.Unmarshal(content, &text) == nil {
		return text, nil
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(content, &parts); err != nil {
		return "", err
	}
	texts := []string{}
	for _, part := range parts {
		if part.Type == "text" {
			texts = append(texts, part.Text)
		}
	}
	return strings.Join(texts, ""), nil
}
