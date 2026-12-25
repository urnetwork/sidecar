//go:build !ios_extension && !sidecar_http

// Git's wire protocol with an outside host (DESIGN-THIRD-PASS.md entry 6, §57; CO-191; gitprotocol-pack for version 0,
// gitprotocol-v2): the packets, the refs a host lists, and the side bands a transfer comes in. A host's every word is
// untrusted: a packet, the list and each name in it have a bound, and what breaks the form ends the transfer.
//
//	packet  four hex digits of length, themselves counted, then the payload; 0000 is a flush, 0001 a mark between two
//	        parts of an answer
//	list    version 0 begins with it: "<oid> <ref>", the first with a NUL and the host's capabilities, then a flush. A
//	        host with no ref lists zeros and capabilities^{}. Version 2 begins with what the host can do, and lists
//	        its refs when asked. "ERR <words>" in any packet is the host's refusal
//	bands   1 is the transfer, 2 the host's progress, whose words are kept with its messages, 3 its error
//
// A reader or writer is one transfer's: not safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// What a host sent breaks git's protocol.
var ErrGitHostProtocol = errors.New("git: the host's answer isn't git's")

const (
	gitHostPacketHeaderByteCount = 4
	// the packet that marks the next part of an answer
	gitHostMark = 1
	// git's LARGE_PACKET_MAX, its header counted
	gitHostPacketByteCount = 65520
	// the ref a host with none lists, and the end of a peeled tag's
	gitHostNoRefs = "capabilities^{}"
	gitHostHead   = "HEAD"
	// how a host that took version 2 begins
	gitHostVersion2 = "version 2\n"
	// what a host lists for a commit it has beside its refs, as often as it likes
	gitHostHave         = ".have"
	gitHostPeeledSuffix = "^{}"
	// the only hash the bundled git has
	gitHostObjectFormat = "sha1"
)

// The words of a host that refused a transfer, bounded and in plain ASCII: untrusted.
type GitHostRefusedError struct {
	Words string
}

// Says that the host refused.
func (self *GitHostRefusedError) Error() string {
	return ErrGitHostRefused.Error()
}

// Matches ErrGitHostRefused.
func (self *GitHostRefusedError) Unwrap() error {
	return ErrGitHostRefused
}

// Untrusted words as text to quote: printable ASCII, tabs and line ends, any other byte a question mark, cut to
// byteCount.
func gitHostWords(words []byte, byteCount int) string {
	words = words[:min(len(words), byteCount)]
	shown := make([]byte, len(words))
	for at, c := range words {
		if c != '\n' && c != '\t' && (c < ' ' || '~' < c) {
			c = '?'
		}
		shown[at] = c
	}
	return string(shown)
}

// Reads a host's packets.
type gitHostPacketReader struct {
	reader   *bufio.Reader
	settings *GitHostSettings
	// whether a mark may come now, and whether the flush read last was one
	takesMark bool
	marked    bool
	buffer    [gitHostPacketByteCount]byte
}

// A reader of the host's packets, under the settings' bounds.
func newGitHostPacketReader(reader io.Reader, settings *GitHostSettings) *gitHostPacketReader {
	return &gitHostPacketReader{reader: bufio.NewReaderSize(reader, gitHostPacketByteCount), settings: settings}
}

// The next packet's payload, until the next call, or that it is a flush, or a mark, which ends a part too. The error of a
// connection that ended is io.ErrUnexpectedEOF: every part of a transfer ends in a packet of its own.
func (self *gitHostPacketReader) next() ([]byte, bool, error) {
	header := self.buffer[:gitHostPacketHeaderByteCount]
	if _, err := io.ReadFull(self.reader, header); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, false, err
	}
	size := 0
	for _, c := range header {
		digit := strings.IndexByte("0123456789abcdef", c)
		if digit < 0 {
			if digit = strings.IndexByte("ABCDEF", c); digit < 0 {
				return nil, false, fmt.Errorf("%w: a packet's length", ErrGitHostProtocol)
			}
			digit += 10
		}
		size = size<<4 | digit
	}
	self.marked = self.takesMark && size == gitHostMark
	if size == 0 || self.marked {
		return nil, true, nil
	}
	if size < gitHostPacketHeaderByteCount || gitHostPacketByteCount < size {
		return nil, false, fmt.Errorf("%w: a packet's length", ErrGitHostProtocol)
	}
	payload := self.buffer[gitHostPacketHeaderByteCount:size]
	if _, err := io.ReadFull(self.reader, payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, false, err
	}
	if words, refused := bytes.CutPrefix(payload, []byte("ERR ")); refused {
		return nil, false, &GitHostRefusedError{Words: gitHostWords(words, self.settings.MessageByteCount)}
	}
	return payload, false, nil
}

// The next packet as a line without its end.
func (self *gitHostPacketReader) line() (string, bool, error) {
	payload, flush, err := self.next()
	return strings.TrimSuffix(string(payload), "\n"), flush, err
}

// Writes a packet.
func gitHostWritePacket(out io.Writer, payload string) error {
	if gitHostPacketByteCount < gitHostPacketHeaderByteCount+len(payload) {
		return fmt.Errorf("%w: a packet of %d bytes", ErrGitHostProtocol, len(payload))
	}
	_, err := io.WriteString(out, fmt.Sprintf("%04x%s", gitHostPacketHeaderByteCount+len(payload), payload))
	return err
}

// Writes a flush.
func gitHostWriteFlush(out io.Writer) error {
	_, err := io.WriteString(out, "0000")
	return err
}

// A ref a host lists.
type gitHostRef struct {
	Name string
	Oid  EvsGitOid
}

// What a host lists.
type gitHostRefs struct {
	// Git's version 2, whose fetches are asked for one command at a time.
	v2 bool
	// Its branches and tags, in its order; every other ref is passed over.
	Refs []gitHostRef
	// The branch its HEAD names, "" where it names none it lists.
	Head         string
	capabilities []string
}

// The commit or tag a ref stands at, nil for none.
func (self *gitHostRefs) Oid(name string) *EvsGitOid {
	at := slices.IndexFunc(self.Refs, func(ref gitHostRef) bool { return ref.Name == name })
	if at < 0 {
		return nil
	}
	oid := self.Refs[at].Oid
	return &oid
}

// Whether the host can do something, named as git names it.
func (self *gitHostRefs) can(capability string) bool {
	return slices.Contains(self.capabilities, capability)
}

// Whether a version 2 host's fetches can do something.
func (self *gitHostRefs) canFetch(feature string) bool {
	return slices.ContainsFunc(self.capabilities, func(capability string) bool {
		features, found := strings.CutPrefix(capability, "fetch=")
		return found && slices.Contains(strings.Fields(features), feature)
	})
}

// Whether an object format a host names is the one there is here.
func gitHostFormatHolds(capability string) error {
	if format, found := strings.CutPrefix(capability, "object-format="); found && format != gitHostObjectFormat {
		return fmt.Errorf("%w: a repository of %s ids", ErrGitHostProtocol, gitHostWords([]byte(format), 16))
	}
	return nil
}

// Reads what git-upload-pack begins with and the refs it has: by version 2 where the host took it, asked on out.
func (self *gitHostPacketReader) uploadRefs(out io.Writer) (*gitHostRefs, error) {
	// the length alone first: a host with nothing to list may send no more than a flush
	opening := fmt.Sprintf("%04x%s", gitHostPacketHeaderByteCount+len(gitHostVersion2), gitHostVersion2)
	for _, size := range []int{gitHostPacketHeaderByteCount, len(opening)} {
		if peeked, err := self.reader.Peek(size); err != nil || string(peeked) != opening[:size] {
			return self.refs()
		}
	}
	if _, _, err := self.next(); err != nil {
		return nil, err
	}
	listed := &gitHostRefs{v2: true}
	byteCount := 0
	for {
		line, flush, err := self.line()
		if err != nil {
			return nil, err
		}
		if flush {
			break
		}
		// a packet of nothing is counted too, since each is a line to keep
		if byteCount += gitHostPacketHeaderByteCount + len(line); self.settings.CapabilityByteCount < byteCount {
			return nil, fmt.Errorf("%w: more than this app reads", ErrGitHostProtocol)
		}
		if err := gitHostFormatHolds(line); err != nil {
			return nil, err
		}
		listed.capabilities = append(listed.capabilities, line)
	}
	request := []string{"command=ls-refs\n"}
	if listed.can("object-format=" + gitHostObjectFormat) {
		request = append(request, "object-format="+gitHostObjectFormat+"\n")
	}
	if err := gitHostWriteCommand(out, request, []string{"symrefs\n", "ref-prefix HEAD\n", "ref-prefix " + GitBranchPrefix + "\n", "ref-prefix " + GitTagPrefix + "\n"}); err != nil {
		return nil, err
	}
	if err := self.list(listed, false); err != nil {
		return nil, err
	}
	return listed, nil
}

// Writes a version 2 command: what it is, a mark, its arguments, a flush.
func gitHostWriteCommand(out io.Writer, command []string, arguments []string) error {
	for _, line := range command {
		if err := gitHostWritePacket(out, line); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(out, "0001"); err != nil {
		return err
	}
	for _, line := range arguments {
		if err := gitHostWritePacket(out, line); err != nil {
			return err
		}
	}
	return gitHostWriteFlush(out)
}

// Reads the list a program of version 0 begins with.
func (self *gitHostPacketReader) refs() (*gitHostRefs, error) {
	listed := &gitHostRefs{}
	if err := self.list(listed, true); err != nil {
		return nil, err
	}
	return listed, nil
}

// Reads the refs a host lists into listed, until a flush: with its capabilities behind the first, as version 0 has
// them, or with none. An error leaves nothing to use.
func (self *gitHostPacketReader) list(listed *gitHostRefs, first bool) error {
	seen := map[string]bool{}
	byteCount := int64(0)
	head := ""
	for ; ; first = false {
		payload, flush, err := self.next()
		if err != nil {
			return err
		}
		if flush {
			break
		}
		byteCount += int64(len(payload))
		if self.settings.RefByteCount < byteCount || self.settings.RefCount < len(seen) {
			return fmt.Errorf("%w: more refs than this app reads", ErrGitHostProtocol)
		}
		text := string(payload)
		if first {
			names, capabilities, found := strings.Cut(text, "\x00")
			if !found {
				return fmt.Errorf("%w: a list with no capabilities", ErrGitHostProtocol)
			}
			text = names
			for _, capability := range strings.Fields(capabilities) {
				listed.capabilities = append(listed.capabilities, capability)
				if target, found := strings.CutPrefix(capability, "symref=HEAD:"); found {
					head = target
				}
				if err := gitHostFormatHolds(capability); err != nil {
					return err
				}
			}
		}
		text = strings.TrimSuffix(text, "\n")
		if strings.HasPrefix(text, "shallow ") {
			// the host's own copy begins there; what it lists stays as it is
			continue
		}
		oidText, name, found := strings.Cut(text, " ")
		if listed.v2 {
			// what the host says of a ref stands behind its name
			var said string
			name, said, _ = strings.Cut(name, " ")
			if target, found := strings.CutPrefix(said, "symref-target:"); found && name == gitHostHead {
				head, _, _ = strings.Cut(target, " ")
			}
		}
		oid, err := evsGitOidDecodeHex([]byte(oidText))
		if !found || err != nil {
			return fmt.Errorf("%w: a ref's line", ErrGitHostProtocol)
		}
		if name == gitHostNoRefs && first || name == gitHostHave {
			continue
		}
		if seen[name] {
			return fmt.Errorf("%w: a ref listed twice", ErrGitHostProtocol)
		}
		seen[name] = true
		if !strings.HasPrefix(name, GitBranchPrefix) && !strings.HasPrefix(name, GitTagPrefix) || strings.HasSuffix(name, gitHostPeeledSuffix) {
			continue
		}
		// a name git itself refuses never becomes a ref here
		if GitCheckRefName(name) != nil || oid == (EvsGitOid{}) {
			continue
		}
		listed.Refs = append(listed.Refs, gitHostRef{Name: name, Oid: oid})
	}
	if strings.HasPrefix(head, GitBranchPrefix) && listed.Oid(head) != nil {
		listed.Head = head
	}
	return nil
}

// Reads the transfer out of a host's side bands until its flush, its progress kept with the messages.
type gitHostBandReader struct {
	packets  *gitHostPacketReader
	messages io.Writer
	// what of the last packet is not read yet
	held []byte
	err  error
}

// Reads the data band, handing the host's messages aside, until a flush ends it.
func (self *gitHostBandReader) Read(p []byte) (int, error) {
	for len(self.held) == 0 {
		if self.err != nil {
			return 0, self.err
		}
		payload, flush, err := self.packets.next()
		switch {
		case err != nil:
			self.err = err
		case flush:
			self.err = io.EOF
		case len(payload) == 0:
			self.err = fmt.Errorf("%w: a packet of no band", ErrGitHostProtocol)
		case payload[0] == 1:
			self.held = payload[1:]
		case payload[0] == 2:
			self.messages.Write(payload[1:])
		case payload[0] == 3:
			self.err = &GitHostRefusedError{Words: gitHostWords(payload[1:], self.packets.settings.MessageByteCount)}
		default:
			self.err = fmt.Errorf("%w: a packet of no band", ErrGitHostProtocol)
		}
	}
	count := copy(p, self.held)
	self.held = self.held[count:]
	return count, nil
}
