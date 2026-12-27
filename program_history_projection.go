//go:build !ios_extension && !sidecar_http

// Build detached Pi content from an allowlist of visible words (QD-2050, QD-2057). No proof,
// signature, raw tool argument, hidden reasoning, private link or session opening crosses this boundary.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"
)

// A personal list that can both mask source text and reject any private markers left in a
// detached projection, including encoded forms. A missing operation disables the projection.
type programHistoryProjector interface {
	programHistoryText(data []byte) ([]byte, int, error)
	programHistoryUnsafeMarker(raw []byte) bool
}

// One bounded traversal. Credential and personal list scans cover joined visible text as well as
// detached text parts. A projection never returns the bytes which were signed.
type programHistoryScan struct {
	matcher   *SecretMatcher
	project   programHistoryProjector
	remaining int
	bytes     int64
	nodes     int
}

// A projected text file or one opaque image requiring an additional per-file review.
type programHistoryFile struct {
	data   []byte
	binary *ProgramExportBinary
}

// The source id is opaque and stable across the two reviews, without carrying the log or its proof.
func programHistoryId(run, node Id) string {
	digest := sha256.New()
	digest.Write(run[:])
	digest.Write(node[:])
	return hex.EncodeToString(digest.Sum(nil))
}

// Classify results using only known public categories. Never display an arbitrary tool name as a category.
func programHistoryCategory(tool string) string {
	switch {
	case strings.HasPrefix(tool, "mail_"):
		return "outside mail"
	case strings.HasPrefix(tool, "calendar_"):
		return "calendar events"
	case tool == "fetch" || tool == "web_fetch":
		return "fetched pages"
	case tool == "read" || tool == "file_read":
		return "file reads"
	case tool != "":
		return "connected services"
	default:
		return ""
	}
}

// Pull only the words of a Pi entry. An unavailable stub never turns into the result's text.
func programHistoryContent(entry *HarnessPiEntry) (string, string, []*HarnessPiBlock) {
	switch entry.Type() {
	case HarnessPiEntryCompaction, HarnessPiEntryBranchSummary:
		return entry.object.str("summary"), "", nil
	case HarnessPiEntryCustomMessage:
		return entry.object.str("content"), "", nil
	case HarnessPiEntryMessage:
		message := entry.Message()
		if message == nil {
			return "", "", nil
		}
		switch message.Role() {
		case HarnessPiRoleUser, HarnessPiRoleAssistant, HarnessPiRoleCustom, HarnessPiRoleBranchSummary, HarnessPiRoleCompactionSummary:
			return message.Text(), "", message.Blocks()
		case HarnessPiRoleToolResult:
			tool := message.ToolName()
			switch tool {
			case "web_search":
				return "[web search stub]", "web searches", nil
			case "mail_list", "mail_read":
				return "[mail reference]", "outside mail", nil
			}
			return message.Text(), programHistoryCategory(tool), message.Blocks()
		}
	}
	return "", "", nil
}

// Mask the person's words on decoded strings and then remove held credentials and record patterns.
// Errors are deliberately independent of the value or the list that refused it.
func (self *programHistoryScan) text(ctx context.Context, value string, removed map[string]int) (string, error) {
	if !utf8.ValidString(value) || int64(len(value)) > self.bytes || self.project == nil {
		return "", errProgramExportUnavailable
	}
	data, err := json.Marshal([]string{value})
	if err != nil {
		return "", errProgramExportUnavailable
	}
	masked, count, err := self.project.programHistoryText(data)
	var decoded []string
	if err != nil || count < 0 || count > self.remaining || json.Unmarshal(masked, &decoded) != nil || len(decoded) != 1 {
		return "", errProgramExportUnavailable
	}
	if count > 0 {
		removed["personal"] += count
		self.remaining -= count
	}
	// The live personal list uses a keyed marker to recognize the same words again.
	// A detached history, editor or goal review carries only the generic replacement.
	// Scan across existing markers before replacing them and recheck the final text, so
	// untrusted marker-shaped input cannot hide a credential or create a new one.
	clean, err := programExportText(ctx, self.matcher, decoded[0], &self.remaining, removed)
	if err != nil {
		return "", err
	}
	if strings.Contains(clean, "[REDACTED") {
		if extra := strings.Count(clean, "[REDACTED") - count; extra > 0 {
			if extra > self.remaining {
				return "", errProgramExportUnavailable
			}
			removed["personal"] += extra
			self.remaining -= extra
		}
		plain := redactMarkerPattern().ReplaceAllString(clean, "[removed]")
		plain = strings.ReplaceAll(plain, "[REDACTED]", "[removed]")
		if strings.Contains(plain, "[REDACTED") {
			return "", errProgramExportUnavailable
		}
		clean, err = programExportText(ctx, self.matcher, plain, &self.remaining, removed)
	}
	if err != nil || self.project.programHistoryUnsafeMarker([]byte(clean)) {
		return "", errProgramExportUnavailable
	}
	return clean, nil
}

// Keep eligible images outside the projected text. Their digest is part of the choice, so a changed
// image cannot receive the consent given to an earlier one. The caller reviews only type and size.
func programHistoryImage(block *HarnessPiBlock, id string, position int) (*programHistoryFile, error) {
	data, media := block.Image()
	if len(data) == 0 || http.DetectContentType(data) != media {
		return nil, errProgramExportUnavailable
	}
	switch media {
	case "image/jpeg", "image/png", "image/gif", "image/webp":
	default:
		return nil, errProgramExportUnavailable
	}
	key, err := json.Marshal([]any{id, position, media, sha256.Sum256(data)})
	if err != nil {
		return nil, errProgramExportUnavailable
	}
	choice := sha256.Sum256(key)
	return &programHistoryFile{data: data, binary: &ProgramExportBinary{Id: hex.EncodeToString(choice[:]), Type: media, Size: int64(len(data))}}, nil
}

// Return a projection only after the session reader has checked all referenced pieces. A missing
// part is omitted with the node, without retaining a hash of the original text. Cross-run references
// survive only if their target survives in the same agent's selected session.
func (self *programHistoryScan) detach(ctx context.Context, candidate *programHistoryRun, tainted bool, node, item *SessionReadNode) (*programHistoryNode, error) {
	body := item.Body
	if SessionNodeType(body.GetType()) == SessionNodeLink {
		return nil, nil
	}
	refs := []Id{node.EntryId}
	if item != node {
		refs = append(refs, item.EntryId)
	}
	budget := self.bytes - int64(len(body.GetItem()))
	for _, part := range body.GetParts() {
		data, held := item.PartBytes[part.GetPointer()]
		if !held || part.GetOmitted() {
			return nil, nil
		}
		budget -= int64(len(data))
		if budget < 0 || len(part.ProtoReflect().GetUnknown()) != 0 {
			return nil, errProgramExportUnavailable
		}
		for _, ref := range part.GetBlobEntryIds() {
			id := recordIdOf(ref)
			if id == (Id{}) {
				return nil, errProgramExportUnavailable
			}
			refs = append(refs, id)
		}
	}
	if budget < 0 || ctx.Err() != nil {
		return nil, errProgramExportUnavailable
	}
	raw, err := sessionItemRestore(body.GetItem(), body.GetParts(), item.PartBytes, sessionPartRestoreHeld)
	if err != nil {
		return nil, errProgramExportUnavailable
	}
	defer clear(raw)
	entry, err := sessionHarnessEntryOf(raw)
	if err != nil || SessionNodeTypeOfPi(entry.Type()) != SessionNodeType(body.GetType()) {
		return nil, errProgramExportUnavailable
	}
	text, category, blocks := programHistoryContent(entry)
	untrusted, _ := sessionHarnessEntryTrust(entry)
	id := programHistoryId(candidate.runId, recordIdOf(node.Body.GetNodeId()))
	out := &programHistoryNode{runId: candidate.runId, entryIds: refs, millis: node.TimeMillis, category: category, removed: map[string]int{}}
	out.word.ProgramEditorCitation = ProgramEditorCitation{Id: id, Agent: candidate.agent, Untrusted: tainted || untrusted || node.Untrusted || item.Untrusted || node.Flagged || item.Flagged}
	if parent := recordIdOf(node.Body.GetParentNodeId()); parent != (Id{}) {
		runId := candidate.runId
		if other := recordIdOf(node.Body.GetParentRunId()); other != (Id{}) {
			runId = other
		}
		out.parent = programHistoryId(runId, parent)
	}
	if text != "" {
		clean, err := self.text(ctx, text, out.removed)
		if err != nil {
			return nil, err
		}
		out.word.Text = clean
		self.bytes -= int64(len(clean))
		for _, part := range body.GetParts() {
			if part.GetMediaType() == sessionPartMediaType && strings.HasSuffix(part.GetPointer(), "/text") ||
				part.GetMediaType() == sessionPartMediaType && strings.HasSuffix(part.GetPointer(), "/content") {
				// The projected visible text includes all adjacent blocks so a split match stays removed.
				out.files = append(out.files, programHistoryFile{data: []byte(clean)})
				self.bytes -= int64(len(clean))
				break
			}
		}
	}
	for index, block := range blocks {
		if block == nil || block.Type() != HarnessPiBlockImage {
			continue
		}
		file, err := programHistoryImage(block, id, index)
		if err != nil {
			return nil, err
		}
		out.files = append(out.files, *file)
		self.bytes -= int64(len(file.data))
	}
	if self.bytes < 0 {
		return nil, errProgramExportUnavailable
	}
	if out.word.Text == "" && len(out.files) == 0 {
		return nil, nil
	}
	return out, nil
}
