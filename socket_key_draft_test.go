//go:build !ios_extension && !sidecar_http

package sidecar

// The socket key of a first config draft pushed again.

import (
	"bytes"
	"encoding/json"
	"testing"
)

// The first CLI device's draft keeps the first head's socket key with its push, across its store's JSON: a retry's
// head, which drew another key, gets the kept one back, a Team's from its starter files; and a draft kept before the
// bootstrap drew one gives the retry none, as the head its push sealed held none.
func TestFirstConfigDraftRestoresItsSocketKey(t *testing.T) {
	net := newTestConfigNet(t)
	wire := func() []byte {
		encoded, err := MarshalSocketKeyFile(NewSocketKeyFile())
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	kept := wire()
	retry, err := testConfigHead(t, net).WithFile(ConfigHeadSocketKeyPath, wire())
	if err != nil {
		t.Fatal(err)
	}
	policyFiles := map[string][]byte{}
	for _, path := range aclSaveHeadPaths {
		policyFiles[path] = nil
	}
	policyFiles[ConfigHeadPolicyPath], policyFiles[ConfigHeadSocketKeyPath] = []byte("{}"), kept
	for _, c := range []struct {
		name  string
		draft *sidecarFirstConfigDraft
		want  []byte
	}{
		{name: "a person's draft", draft: &sidecarFirstConfigDraft{SocketKey: kept, SignedPush: []byte{1}}, want: kept},
		{name: "a Team's draft", draft: &sidecarFirstConfigDraft{Team: true, PolicyFiles: policyFiles, SocketKey: kept, SignedPush: []byte{1}}, want: kept},
		{name: "a draft kept before the first key", draft: &sidecarFirstConfigDraft{SignedPush: []byte{1}}},
	} {
		record, err := json.Marshal(c.draft)
		if err != nil {
			t.Fatal(err)
		}
		draft := &sidecarFirstConfigDraft{}
		if err := json.Unmarshal(record, draft); err != nil {
			t.Fatal(err)
		}
		head, err := draft.restoreHead(retry)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !bytes.Equal(head.File(ConfigHeadSocketKeyPath), c.want) {
			t.Errorf("%s: the retry's head holds another socket key than the kept push sealed", c.name)
		}
	}
}
