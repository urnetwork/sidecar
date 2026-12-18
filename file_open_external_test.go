//go:build !js && !ios_extension && !sidecar_http

// The external editor and the observed writer each own their changes.
package sidecar

import (
	"crypto/sha256"
	"path/filepath"
	"testing"
)

// Only the exact path, device and current interval may retain a version.
// The redactor at exit is the final authority for any recovery offer.
func TestFileEditorDisplaced(t *testing.T) {
	core, workspace, agentId := testFileEditorHost(t)
	settings := DefaultFileEditorSettings()
	target, err := core.fileWorkspace(agentId.String(), settings)
	if err != nil {
		t.Fatal(err)
	}
	base, err := target.read(t.Context(), "notes.md")
	if err != nil {
		t.Fatal(err)
	}
	editor := &fileOpenSession{device: core.Identity().SidecarId, store: &fileOpenStore{fileOpenTarget: target, checkpoint: &fileDraftCheckpoint{}}, session: &fileEditorSession{settings: settings, base: base}}
	active := core.editors()
	editor.session.setHold = func(hold bool) { active.hold(editor, hold) }
	active.sessions["edit"] = editor
	start, err := core.fileExternal(t.Context(), "edit", false)
	if err != nil || start.Path != filepath.ToSlash(filepath.Join(workspace.HostPath(), "notes.md")) {
		t.Fatalf("start %v %v", start, err)
	}
	data := []byte("attached")
	digest := sha256.Sum256(data)
	core.FileObservedWrite(start.Path+".other", digest[:], data)
	if editor.observed != nil {
		t.Fatal("another file supplied an offer")
	}
	unrelated := &fileOpenSession{device: NewId(), watchPath: start.Path}
	active.sessions["other"] = unrelated
	older := []byte("older")
	first := sha256.Sum256(older)
	core.FileObservedWrite(start.Path, first[:], older)
	core.FileObservedWrite(start.Path, digest[:], data)
	data[0] = 'x'
	if unrelated.observed != nil || editor.observed == nil || string(editor.observed.content) != "attached" {
		t.Fatal("expected latest independent snapshot for this device only")
	}
	redactor := newTestRedactor(t)
	review := &FileEditorResult{}
	fileExternalOffer(redactor, review, editor.observed, base, settings)
	if review.State != "external_conflict" || review.Text != "attached" || review.ReadOnly != "" {
		t.Fatal("verified text was unavailable")
	}
	secret, _, _ := expandRedactTestText(t, loadRedactTestCorpus(t).Positives[0].Text, 1)
	private := []byte(secret)
	secretDigest := sha256.Sum256(private)
	core.FileObservedWrite(start.Path, secretDigest[:], private)
	fileExternalOffer(redactor, review, editor.observed, base, settings)
	if review.Text != "" || review.ReadOnly == "" {
		t.Fatal("newly sensitive content entered a conflict")
	}
	for _, withheld := range [][]byte{nil, []byte("wrong bytes"), make([]byte, settings.EditByteCount+1)} {
		core.FileObservedWrite(start.Path, digest[:], withheld)
		notice := &FileEditorResult{}
		fileExternalOffer(redactor, notice, editor.observed, base, settings)
		if notice.ReadOnly == "" || notice.Text != "" || editor.observed.content != nil {
			t.Fatal("withheld bytes entered an exit prompt")
		}
	}
	core.FileObservedWrite(start.Path, digest[:], []byte("attached"))
	if _, err := workspace.WriteFile("notes.md", []byte("attached")); err != nil {
		t.Fatal(err)
	}
	finished, err := core.fileExternal(t.Context(), "edit", true)
	if err != nil || finished.State != "changed" || editor.observed != nil || editor.released != nil || editor.watchPath != "" {
		t.Fatalf("attached version was claimed as the person's save %v %v", finished, err)
	}
	core.FileObservedWrite(start.Path, digest[:], []byte("attached"))
	if editor.observed != nil {
		t.Fatal("observation survived the editor interval")
	}
}
