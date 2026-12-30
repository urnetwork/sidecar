//go:build !ios_extension

// A turn inherits the verified stream, cadence and version of its run
// card. Only the author's vault can contribute its visible words or links.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A node id for an attached harness's line, independent of reader order.
func indexTranscriptNodeId(entryId Id, offset uint64) Id {
	h := sha256.New()
	h.Write([]byte("UR turn line"))
	h.Write(entryId[:])
	h.Write(binary.BigEndian.AppendUint64(nil, offset))
	return Id(h.Sum(nil)[:len(Id{})])
}

// A separate name for each human-led turn, even across a session fork.
func indexTurnName(runId, nodeId Id) []byte {
	return []byte("turn/" + hex.EncodeToString(runId[:]) + "/" + hex.EncodeToString(nodeId[:]))
}

// What the names of a run's turns begin with.
func indexTurnPrefix(runId Id) []byte {
	return []byte("turn/" + hex.EncodeToString(runId[:]) + "/")
}

// A transcript link is bound by its written spelling and its span within
// the line. Calls have no span and must name a corresponding path operand.
func indexLineLinks(words []fileWords, held []*protocol.FileLink) ([]*protocol.FileLink, []*protocol.FileLink) {
	// Offsets restart on each line. Consume only one link for each
	// occurrence, retaining all later occurrences in their stored order.
	type occurrence struct {
		written string
		start   uint64
		length  uint32
		kind    uint32
		who     uint32
	}
	if len(held) == 0 {
		return nil, nil
	}
	available := map[occurrence]int{}
	var offset uint64
	for _, part := range words {
		who := uint32(3)
		if part.user {
			who = 1
		}
		for _, name := range part.paths {
			available[occurrence{written: name, kind: fileToolKind(part.tool), who: who}]++
		}
		for _, at := range fileMentionPattern.FindAllStringIndex(part.text, -1) {
			name := strings.TrimRight(part.text[at[0]:at[1]], ".:")
			available[occurrence{written: name, start: offset + uint64(at[0]), length: uint32(len(name)), kind: 1, who: who}]++
		}
		for _, link := range held {
			// a name of the network may hold a space, which ends no name there
			written, start := link.GetWritten(), link.GetStart()
			if strings.Contains(written, " ") && isEvsPlaceText(written) && link.GetKind() == 1 && offset <= start && start-offset < uint64(len(part.text)) &&
				strings.HasPrefix(part.text[start-offset:], written) {
				available[occurrence{written: written, start: start, length: link.GetLength(), kind: 1, who: who}]++
			}
		}
		offset += uint64(len(part.text))
	}
	matched := []*protocol.FileLink{}
	rest := []*protocol.FileLink{}
	for _, link := range held {
		key := occurrence{written: link.GetWritten(), start: link.GetStart(), length: link.GetLength(), kind: link.GetKind(), who: link.GetWho()}
		if available[key] > 0 {
			available[key]--
			matched = append(matched, link)
		} else {
			rest = append(rest, link)
		}
	}
	return matched, rest
}

// A redacted turn, including enough to resolve an authorized result even
// when the linked path field of the index row was cut.
type fileTurn struct {
	nodeId Id
	// The name the person knows the session by, empty where its context is not held.
	session string
	user    string
	agent   string
	links   []*protocol.FileLink
	seconds int64
	tainted bool
	private bool
}

// A sorted copy at the card's epoch. Never use a superseded, unreadable
// or erased entry to fill in text or link identities.
func indexFileTurns(args *indexRunCardArgs) []*fileTurn {
	if args.logKind != protocol.RepoKind_REPO_KIND_VAULT {
		return nil
	}
	seen := map[Id]bool{}
	entries := []*indexRecordEntry{}
	for _, entry := range args.entries {
		if runId, ok := entry.runId(); !ok || runId != args.runId || entry.keyGone || entry.unreadable || seen[entry.entryId] || args.erasedAtEpoch(entry) {
			continue
		}
		entries = append(entries, entry)
		seen[entry.entryId] = true
	}
	slices.SortFunc(entries, indexRecordFoldCompare)
	turns := []*fileTurn{}
	limit := args.settings.CardTextByteCount
	for _, entry := range entries {
		take := func(nodeId Id, words []fileWords, links []*protocol.FileLink, private bool) {
			if len(words) == 0 && len(links) == 0 {
				return
			}
			if len(turns) == 0 || len(words) > 0 && words[0].user {
				turns = append(turns, &fileTurn{nodeId: nodeId, seconds: entry.header.GetTimeMillis() / 1000})
			}
			turn := turns[len(turns)-1]
			turn.tainted = turn.tainted || entry.header.GetTainted()
			turn.private = turn.private || private
			for _, part := range words {
				if part.user {
					turn.user = indexCutUtf8(strings.TrimSpace(turn.user+"\n"+part.text), limit)
				} else {
					turn.agent = indexCutUtf8(strings.TrimSpace(turn.agent+"\n"+part.text+" "+strings.Join(part.paths, " ")), limit-len(turn.user))
				}
			}
			turn.links = append(turn.links, links...)
		}
		switch entry.kind() {
		case RecordKindSessionEntry:
			body, ok := indexRunCardBody(entry, &protocol.SessionEntryBody{})
			if !ok || len(body.NodeId) != len(Id{}) {
				continue
			}
			take(Id(body.NodeId), fileVisibleWords(body.Item), body.Links, body.Marks != 0)
		case RecordKindTranscript:
			body, ok := indexRunCardBody(entry, &protocol.TranscriptBody{})
			if !ok {
				continue
			}
			links := body.Links
			var offset uint64
			for line := range bytes.Lines(body.Lines) {
				words := fileVisibleWords(line)
				lineLinks, pending := indexLineLinks(words, links)
				links = pending
				take(indexTranscriptNodeId(entry.entryId, offset), words, lineLinks, false)
				offset++
			}
		case RecordKindToolCall:
			body, ok := indexRunCardBody(entry, &protocol.ToolCallBody{})
			if !ok {
				continue
			}
			var input map[string]any
			_ = json.Unmarshal(body.Input, &input)
			call := fileCallWords(body.ToolName, input)
			for _, name := range body.Paths {
				if !slices.Contains(call.paths, name) {
					call.paths = append(call.paths, name)
				}
			}
			if len(call.paths) != 0 || call.text != "" || len(body.Links) != 0 {
				take(entry.entryId, []fileWords{call}, body.Links, false)
			}
		}
	}
	return turns
}

// Registered fields 7 through 11 match the run card. Field 12 follows the
// normal row codec, including its cut flag and rune-safe 256 byte limit.
func indexTurnDocuments(args *indexRunCardArgs, card *IndexDocument) ([]*IndexDocument, error) {
	docs := []*IndexDocument{}
	kinds := []string{"", "mention", "read", "wrote", "created", "moved", "deleted", "opened", "exported"}
	for _, turn := range indexFileTurns(args) {
		paths := []string{}
		for _, link := range turn.links {
			if link == nil || link.Path == "" || link.Kind == 0 || int(link.Kind) >= len(kinds) {
				continue
			}
			paths = append(paths, kinds[link.Kind], link.Path)
		}
		linked := strings.Join(paths, " ")
		text := strings.TrimSpace(turn.user + "\n" + turn.agent + "\n" + linked)
		if text == "" {
			continue
		}
		title, _, _ := strings.Cut(text, "\n")
		document := &IndexDocument{Kind: IndexDocDerived, Name: indexTurnName(args.runId, turn.nodeId), Version: card.Version, StartedSeconds: uint64(max(0, turn.seconds)), Tainted: turn.tainted || card.Tainted}
		for field := indexFieldFirstRegistered + 1; field <= indexFieldFirstRegistered+5; field++ {
			document.Fields[field] = slices.Clone(card.Fields[field])
		}
		document.Fields[indexFieldTitle] = []byte(indexCutUtf8(indexRowText(title), args.settings.TitleByteCount))
		document.Fields[indexFieldBody] = []byte(indexCutUtf8(text, args.settings.CardTextByteCount))
		document.Fields[indexFieldFirstRegistered] = []byte("turn")
		document.Fields[indexFieldFirstRegistered+6] = []byte(linked)
		if err := indexRecordFieldRegistry().check(document); err != nil {
			return nil, err
		}
		docs = append(docs, document)
	}
	return docs, nil
}

// Before cutting a run, name every current turn on the affected writer's
// stream. An erased prompt can otherwise leave the words of older agents
// attached to a different first node. No other stream contributes here.
func indexRecordTurnNames(entries []*RecordReadEntry, writer, run Id) [][]byte {
	names := indexRecordTurnNamesOf(entries, writer, run, func(state RecordEntryState) bool { return state == RecordEntryLive })
	// a prompt a redaction rewrote still tells the turn it began, whose document holds its first words
	for _, name := range indexRecordTurnNamesOf(entries, writer, run, RecordEntryState.worded) {
		if !slices.ContainsFunc(names, func(held []byte) bool { return bytes.Equal(held, name) }) {
			names = append(names, name)
		}
	}
	return names
}

// indexRecordTurnNames, over the entries whose state takes admits.
func indexRecordTurnNamesOf(entries []*RecordReadEntry, writer, run Id, takes func(state RecordEntryState) bool) [][]byte {
	args := &indexRunCardArgs{logKind: protocol.RepoKind_REPO_KIND_VAULT, runId: run, settings: DefaultIndexRecordSettings(), erasedAtEpoch: func(*indexRecordEntry) bool { return false }}
	for _, entry := range entries {
		if entry == nil || entry.Header == nil || entry.BodyInvalid || entry.BodyGeneric || !takes(entry.State) ||
			!bytes.Equal(entry.Header.Header.GetRunId(), run[:]) {
			continue
		}
		for _, copy := range entry.Copies {
			if copy.StreamSidecarId != writer {
				continue
			}
			args.entries = append(args.entries, &indexRecordEntry{entryId: entry.EntryId, header: entry.Header.Header, version: copy.Version, body: entry.Body})
			break
		}
	}
	names := [][]byte{}
	for _, turn := range indexFileTurns(args) {
		names = append(names, indexTurnName(run, turn.nodeId))
	}
	return names
}
