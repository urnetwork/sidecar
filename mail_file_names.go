//go:build !ios_extension

// What a message says of files, kept in its i/ entry so that a search for a file never opens a message its words
// chose (DESIGN-THIRD-PASS.md entry 5, part E; I-19):
//
//	names     the files its subject and text name, `ur://` links among them, as written. A reader resolves them against
//	          the files its caller may read at that moment, so a name kept here opens nothing and says nothing of them
//	sent to   on a sent copy alone, whom the person wrote to: the first 8 bytes of SHA-256 of each address
//
// Both go with the entry when the message is erased. Nothing here is logged (I-13). Package-level functions are safe
// for concurrent use.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"net/mail"
	"path"
	"slices"
	"strings"
	"unicode"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// MAIL-FORMAT.md's caps on what an IndexEntry holds of files and of a sent copy's recipients. Format values.
const (
	mailIndexFileNameMaxCount      = 16
	mailIndexFileNamesMaxByteCount = 1024
	mailIndexFileNameMaxByteCount  = 512
	mailIndexSentToMaxCount        = 32
)

// The fields that make a file row of an entry's bytes.
const (
	mailIndexEntryAttachmentsField = 10
	mailIndexEntryFileNamesField   = 17
	mailIndexEntrySentToField      = 18
)

// The files that texts name, in their order and each once: a whole `ur://` link, or a word that ends as a file's name
// does. An address on the web and an e-mail address name none.
func mailFileNames(texts ...string) []string {
	names := []string{}
	byteCount := 0
	for _, text := range texts {
		for _, at := range fileMentionPattern.FindAllStringIndex(text, -1) {
			if mailIndexFileNameMaxCount <= len(names) {
				return names
			}
			name := strings.TrimRight(text[at[0]:at[1]], ".:")
			if mailIndexFileNameMaxByteCount < len(name) || !mailFileNameFits(name) || slices.Contains(names, name) || mailIndexFileNamesMaxByteCount < byteCount+len(name) {
				continue
			}
			names = append(names, name)
			byteCount += len(name)
		}
	}
	return names
}

// Whether the name looks like a file's: one with an ending, or a ur:// link into a repo.
func mailFileNameFits(name string) bool {
	if rest, ok := strings.CutPrefix(name, "ur://"); ok {
		return 2 <= strings.Count(strings.Trim(rest, "/"), "/")
	}
	base := path.Base(name)
	ending := path.Ext(base)
	return ending != base && 1 < len(ending) && strings.ContainsFunc(ending, unicode.IsLetter) && !strings.Contains(name, "@") && !strings.Contains(name, "://")
}

// An address as `sent_to` keeps it, 0 for none.
func mailSentToKey(address string) uint64 {
	address, _ = mailBlockAddress(address)
	if address == "" {
		return 0
	}
	sum := sha256.Sum256([]byte(address))
	return binary.BigEndian.Uint64(sum[:8])
}

// Whom the message's To, Cc and Bcc fields name, as `sent_to` keeps them.
func (self *MailParsed) sentTo() []uint64 {
	keys := []uint64{}
	parser := &mail.AddressParser{WordDecoder: mailWordDecoder}
	for _, field := range self.recipientFields {
		addresses, err := parser.ParseList(field)
		if err != nil {
			continue
		}
		for _, address := range addresses {
			if key := mailSentToKey(address.Address); key != 0 && !slices.Contains(keys, key) && len(keys) < mailIndexSentToMaxCount {
				keys = append(keys, key)
			}
		}
	}
	return keys
}

// What the file search takes from one message's entry.
type mailFileRow struct {
	// its From, untrusted
	from     string
	names    []string
	attached []string
	// it came from outside the network
	outside bool
	// its From is proved: the network's own, or DMARC passed
	proved bool
	// ingest found a sign-in code in it
	hasCode bool
}

// The row of an entry's bytes, and whom it was sent to; a nil row where it neither names nor carries a file.
func mailFileRowOf(record []byte) (*mailFileRow, []uint64) {
	needed := false
	for rest := record; 0 < len(rest) && !needed; {
		number, wireType, tagByteCount := protowire.ConsumeTag(rest)
		if tagByteCount < 0 {
			return nil, nil
		}
		valueByteCount := protowire.ConsumeFieldValue(number, wireType, rest[tagByteCount:])
		if valueByteCount < 0 {
			return nil, nil
		}
		needed = number == mailIndexEntryAttachmentsField || number == mailIndexEntryFileNamesField || number == mailIndexEntrySentToField
		rest = rest[tagByteCount+valueByteCount:]
	}
	if !needed {
		return nil, nil
	}
	entry := &protocol.IndexEntry{}
	if proto.Unmarshal(record, entry) != nil {
		return nil, nil
	}
	row := &mailFileRow{
		from: entry.GetFrom(), names: entry.GetFileNames(), outside: MailEntryUntrusted(entry),
		proved:  !MailEntryUntrusted(entry) || entry.GetAuthResults().GetDmarc() == protocol.DmarcVerdict_DMARC_PASS,
		hasCode: entry.GetOneTimeCode() != "",
	}
	for _, attachment := range entry.GetAttachments() {
		if name := attachment.GetName(); name != "" {
			row.attached = append(row.attached, name)
		}
	}
	sentTo := entry.GetSentTo()
	if entry.GetTlsLabel() != protocol.MailTlsLabel_MAIL_TLS_LABEL_UNSPECIFIED {
		sentTo = nil
	}
	if len(row.names) == 0 && len(row.attached) == 0 {
		return nil, sentTo
	}
	return row, sentTo
}

// Keeps what a message says of files, the first entry of an id winning as the list has it. Only the mailbox's own sent
// copies say whom the person wrote to.
func (self *mailViewMonth) noteFiles(source uint16, id Id, record []byte) {
	if _, ok := self.files[id]; ok {
		return
	}
	row, sentTo := mailFileRowOf(record)
	if row != nil {
		self.files[id] = row
	}
	if source == 0 {
		for _, key := range sentTo {
			self.sentTo[key] = true
		}
	}
}

// The sender of a From value as a person reads it, and its address; the whole value where no address parses.
func mailSender(from string) (name string, address string) {
	parser := &mail.AddressParser{WordDecoder: mailWordDecoder}
	addresses, err := parser.ParseList(from)
	if err != nil || len(addresses) == 0 {
		return from, ""
	}
	name = mailCleanLine(addresses[0].Name, mailIndexFromMaxByteCount)
	if name == "" {
		name = addresses[0].Address
	}
	return name, addresses[0].Address
}
