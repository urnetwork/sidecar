//go:build !ios_extension && !sidecar_http

// The attached-session tools share the Harness's validation and never expose the person's decisions.
// The caller derives source from the daemon's recorded run, never from tool arguments or the relay's cwd.
package sidecar

import (
	"context"
	"path/filepath"
	"strings"
)

// What the tools take for a place of a thread.
const threadTakesFolder = "a folder of this session's own, or is left out"

// A location within the authenticated session's folder. Validate it without following a caller-provided link.
func threadSessionLocation(source ThreadSource, where string) (string, error) {
	if source.Kind != ThreadSourceSession || source.Session == "" || source.Harness == "" {
		return "", ErrThreadFolderRefused
	}
	folder, err := threadMonitorFolder(source.Folder)
	if err != nil || folder != source.Folder {
		return "", ErrThreadFolderRefused
	}
	if where == "" {
		return folder, nil
	}
	if strings.Contains(where, "://") {
		return "", ErrThreadFolderRefused
	}
	if !filepath.IsAbs(where) {
		where = filepath.Join(folder, where)
	}
	relative, err := filepath.Rel(folder, where)
	if err != nil || !filepath.IsLocal(relative) {
		return "", ErrThreadFolderRefused
	}
	return filepath.Clean(where), nil
}

// Only the current folder's open items and recently dropped items. No archive, live answer or special
// editor or redaction operation is exposed. The session taints before the first line reaches the model.
func (self *Harness) SessionThreads(ctx context.Context, source ThreadSource, where string) ([]string, error) {
	if self.threads == nil {
		return nil, ErrHarnessThreadsUnavailable
	}
	if _, err := threadSessionLocation(source, ""); err != nil {
		return nil, err
	}
	root, err := threadSessionLocation(source, where)
	if err != nil {
		return nil, refusalNaming(ErrThreadFolderRefused, err, "where", threadTakesFolder)
	}
	store := self.threads.store
	versions, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	now := store.Now()
	settings := store.Settings()
	result := []string{}
	for _, v := range versions {
		t := v.Thread
		if t.What == ThreadWhatRedacted || t.What == ThreadWhatEditorDraft {
			continue
		}
		if !t.State.Counted() && !threadRestorable(t, now, settings) {
			continue
		}
		if !threadScoped(t, root) {
			continue
		}
		if len(result) >= settings.ListMaxCount {
			break
		}
		line := harnessThreadLine(v, now, t.State == ThreadStateDropped)
		if vault, ok := store.(*ThreadStore); ok {
			if line, err = vault.toolLine(line); err != nil {
				return nil, err
			}
		}
		result = append(result, line)
	}
	return result, nil
}

// Validate a complete batch before filing any member. The tool cannot supply an id, state or evidence. startedMillis is
// when the session began, 0 where that is not known: another's thread open before then stands as it is.
func (self *Harness) FileSessionThreads(ctx context.Context, source ThreadSource, startedMillis int64, raw []byte) ([]string, error) {
	if self.threads == nil {
		return nil, ErrHarnessThreadsUnavailable
	}
	if _, err := threadSessionLocation(source, ""); err != nil {
		return nil, err
	}
	store := self.threads.store
	settings := store.Settings()
	filings, err := harnessDecodeThreadFilings(raw, settings)
	if err != nil {
		return nil, err
	}
	var built []*Thread
	for _, filing := range filings {
		if filing.Where != nil && filing.Where.Repository != "" {
			repo, err := threadSessionLocation(source, filing.Where.Repository)
			if err != nil {
				return nil, refusalNaming(ErrThreadFolderRefused, err, "nothing was filed: where.repository", threadTakesFolder)
			}
			filing.Where.Repository = repo
		}
		t, err := harnessThreadOfFiling(filing, source, nil, settings)
		if err != nil {
			return nil, err
		}
		t.Id = NewId()
		if err := t.validate(settings); err != nil {
			// its texts are constant
			return nil, refusalSaying(ErrThreadInvalid, "nothing was filed: "+err.Error())
		}
		built = append(built, t)
	}
	ids := []string{}
	for _, t := range built {
		filing, err := store.File(ctx, &ThreadFileArgs{Thread: t, Source: RecordSourceObserved, Agent: true, StartedMillis: startedMillis})
		if err != nil {
			return nil, err
		}
		ids = append(ids, threadReviewId(filing.Version.Thread.Id))
	}
	return ids, nil
}
