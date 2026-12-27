//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A local update compares the receipt's actual installed tree with one
// public pin. Public commit text is display data, never work instructions.
package sidecar

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Before releasing any archive, recheck the same signed version and its
// device receipt. The change reader recomputes the previous tree digest.
func (self *programImportOwner) InstalledSource(ctx context.Context, enclave, snapshot string, limit int64) ([]byte, error) {
	if err := self.current(ctx); err != nil {
		return nil, err
	}
	view, err := self.DefinitionSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > self.settings.CompressedMaxByteCount {
		return nil, ErrProgramImportTree
	}
	var version *ProgramVersion
	for _, entry := range view.Versions {
		if entry == nil || entry.Program == nil {
			return nil, ErrProgramImportChanged
		}
		ref := entry.Program.Import
		if entry.Program.Kind != ProgramKindImport || ref == nil || ref.Removed || ref.Enclave != enclave {
			continue
		}
		if version != nil || entry.Source != RecordSourceApprover || !ref.installed() || ref.Snapshot != snapshot {
			return nil, ErrProgramImportChanged
		}
		version = entry
	}
	if version == nil {
		return nil, ErrProgramImportChanged
	}
	record, err := self.importReceipt(ctx, version)
	if err != nil || record == nil || record.installedEntryId != version.EntryId || record.billingAgentId == (Id{}) {
		return nil, ErrProgramImportChanged
	}
	id, err := ParseId(enclave)
	digest, ok := agentxSha256(snapshot)
	if err != nil || !ok {
		return nil, ErrProgramImportChanged
	}
	store := self.provider.launcher.store
	read, err := store.Read(ctx, id)
	if err != nil {
		return nil, err
	}
	target, _, err := enclaveAdmittedTarget(read.File, store.settings)
	if err != nil || target.EnclaveId != id || read.File.Role != "agents" {
		return nil, ErrProgramImportChanged
	}
	archive, err := self.provider.source.importArchive(ctx, target, version.EntryId, ProgramSha256(digest), limit)
	if err != nil {
		return nil, err
	}
	if len(archive) == 0 || int64(len(archive)) > limit {
		return nil, ErrProgramImportChanged
	}
	current, err := self.settings.importVersion(ctx, version.Program.Import)
	if err != nil || current == nil || current.EntryId != version.EntryId {
		return nil, ErrProgramImportChanged
	}
	if err = self.current(ctx); err != nil {
		return nil, err
	}
	return archive, nil
}

// Do not follow a server's next-page URL or a comparison against a
// different branch. Incomplete comparisons are unavailable for updates.
func programImportCompareURL(source, previous, next string) (*url.URL, error) {
	target, err := programImportRepositoryURL(source)
	if err != nil || !importCommit(previous) || !importCommit(next) || previous == next || len(previous) != len(next) {
		return nil, ErrProgramImportChanged
	}
	switch target.Host {
	case "github.com":
		target.Host = "api.github.com"
		target.Path = "/repos" + target.Path + "/compare/" + previous + "..." + next
	case "gitlab.com":
		repo := strings.TrimPrefix(target.Path, "/")
		target.Path = "/api/v4/projects/" + repo + "/repository/compare"
		target.RawPath = "/api/v4/projects/" + url.PathEscape(repo) + "/repository/compare"
		target.RawQuery = url.Values{"from": {previous}, "to": {next}, "straight": {"true"}}.Encode()
	case "bitbucket.org":
		target.Host = "api.bitbucket.org"
		target.Path = "/2.0/repositories" + target.Path + "/commits/" + next
		target.RawQuery = url.Values{"exclude": {previous}}.Encode()
	default:
		target.Path = "/api/v1/repos" + target.Path + "/compare/" + previous + "..." + next
	}
	return target, nil
}

// Only the public display fields survive. Reject incomplete or ambiguous
// JSON and output in an order whose final row is the reviewed new pin.
func programImportComparison(data []byte, source *importSource, previous, next string, maxCount int) ([]ProgramImportCommit, error) {
	type author struct {
		Name string
		Date string
		Raw  string
	}
	type commit struct {
		Sha    string
		Commit struct {
			Author  author
			Message string
		}
		Id         string
		AuthorName string `json:"author_name"`
		Authored   string `json:"authored_date"`
		Message    string
		Hash       string
		Author     author
		Date       string
	}
	var response struct {
		Base           *commit `json:"base_commit"`
		Total          *int    `json:"total_commits"`
		CompareTimeout bool    `json:"compare_timeout"`
		Commits        []commit
		Values         []commit
		Next           string
	}
	canonical, err := CanonicalJson(data)
	if err != nil || json.Unmarshal(canonical, &response) != nil || response.CompareTimeout || response.Next != "" ||
		response.Total != nil && *response.Total != len(response.Commits) || response.Base != nil && response.Base.Sha != previous {
		return nil, ErrProgramImportChanged
	}
	rows := response.Commits
	if source.host == "github.com" && (response.Total == nil || response.Base == nil) {
		return nil, ErrProgramImportChanged
	}
	if source.host == "bitbucket.org" {
		rows = response.Values
		slices.Reverse(rows)
	}
	if len(rows) == 0 || len(rows) > maxCount {
		return nil, ErrProgramImportChanged
	}
	if rows[0].Sha == next || rows[0].Id == next {
		slices.Reverse(rows)
	}
	entries := make([]ProgramImportCommit, 0, len(rows))
	for _, row := range rows {
		hash, name, message, date := row.Sha, row.Commit.Author.Name, row.Commit.Message, row.Commit.Author.Date
		switch source.host {
		case "gitlab.com":
			hash, name, message, date = row.Id, row.AuthorName, row.Message, row.Authored
		case "bitbucket.org":
			hash, name, message, date = row.Hash, row.Author.Raw, row.Message, row.Date
		}
		instant, err := time.Parse(time.RFC3339, date)
		if err != nil || len(hash) != len(previous) || name == "" || message == "" {
			return nil, ErrProgramImportChanged
		}
		entries = append(entries, ProgramImportCommit{Commit: hash, Author: name, Message: message, Date: instant.Format(time.DateOnly)})
	}
	if !validImportCommitList(entries, source, previous, next) {
		return nil, ErrProgramImportChanged
	}
	return entries, nil
}

// Check the forge comparison against both revisions and the import size limits.
func (self *programImportOwner) ImportCommits(ctx context.Context, source, previous, next string) ([]ProgramImportCommit, error) {
	target, err := programImportCompareURL(source, previous, next)
	if err != nil {
		return nil, err
	}
	parsed, err := parseImportSource(source)
	if err != nil {
		return nil, err
	}
	if err = self.current(ctx); err != nil {
		return nil, err
	}
	data, err := self.readPublic(ctx, target, self.settings.CompressedMaxByteCount)
	if err != nil {
		return nil, err
	}
	return programImportComparison(data, parsed, previous, next, self.settings.EntryMaxCount)
}
