//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
)

// Each place that reads an id which a person, an agent or another program gives takes it in both forms, and nothing that
// is no id (owner decision 1740).
func TestCallersIdsAreReadInEachForm(t *testing.T) {
	checkIdReader(t, "a message's id", func(text string) (Id, error) {
		id, err := ParseAgentMessageId(text)
		return Id(id), err
	})
	checkIdReader(t, "a thread's id", func(text string) (Id, error) {
		id, err := ParseAgentThreadId(text)
		return Id(id), err
	})
	checkIdReader(t, "the thread to decide", threadReviewParseId)
	checkIdReader(t, "a log", func(text string) (Id, error) {
		id, ok := recordProjectionLogId(text)
		if !ok {
			return Id{}, ErrRecordProjectionLog
		}
		return id, nil
	})
	checkIdReader(t, "a draft to open", func(text string) (Id, error) {
		if text == "" {
			// none is named
			return Id{}, ErrFileDraftChanged
		}
		return fileDraftSelection(FileOpenArgs{DraftId: text}, []Id{NewId(), testIdOfTexts})
	})
	checkIdReader(t, "a draft to restore", func(text string) (Id, error) {
		if text == "" {
			return Id{}, ErrFileDraftChanged
		}
		return fileDraftSelection(FileOpenArgs{DraftId: text, Restore: true}, nil)
	})
	checkIdReader(t, "a remote", func(text string) (Id, error) {
		remote, err := ParseGitRemoteUrl("ur://team/id:" + text)
		if err != nil {
			return Id{}, err
		}
		return remote.RepoId, nil
	})
	if id, err := threadReviewParseId(Id{}.String()); err == nil {
		t.Errorf("the zero id names the thread %v", id)
	}
	for _, text := range testIdTexts() {
		if ToolIdNames(text.text, testIdOfTexts) != text.isId || text.isId && !ToolIdSame(text.text, testIdDigits) {
			t.Errorf("%q names the id: %t", text.text, !text.isId)
		}
	}
	if ToolIdSame(testIdDigits[:8], testIdDigits) || !ToolIdSame("build", "build") || ToolIdSame("build", "Build") {
		t.Error("texts that are no ids are compared otherwise than as they are")
	}
}

// A path and a message's bytes hold 32 digits, so that one message has one path and one text.
func TestAgentMessagePathHasOneText(t *testing.T) {
	path := AgentMessagePath(AgentThreadId(testIdOfTexts), AgentMessageId(testIdOfTexts))
	for _, c := range testIdTexts() {
		other := path[:len(path)-len(testIdDigits)-len(agentMessageFileSuffix)] + c.text + agentMessageFileSuffix
		if _, _, ok := ParseAgentMessagePath(other); ok != (c.text == testIdDigits) {
			t.Errorf("%q is a message's path: %t", other, ok)
		}
	}
}
