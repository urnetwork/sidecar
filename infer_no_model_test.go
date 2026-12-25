//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
)

// A person without a model is told why, whose rules it is, and the ways that work on this device, in one order; a
// person with any model, and a list asked for a part, is told nothing.
func TestInferNoModelSaysWhyAndTheWaysOut(t *testing.T) {
	local := func(state InferPullFileState, unavailable string) *InferModelsEntry {
		return &InferModelsEntry{Name: "local-small", Kind: InferCatalogKindLocal, Unavailable: unavailable,
			Local: &InferModelsLocal{File: "small.gguf", ByteCount: 3_000_000_000, State: state}}
	}
	private := func(unavailable string) *InferModelsEntry {
		return &InferModelsEntry{Name: "chutes-model", Kind: InferCatalogKindTee, Unavailable: unavailable}
	}
	for _, test := range []struct {
		name       string
		unread     bool
		refused    []string
		filter     *InferModelsFilter
		entries    []*InferModelsEntry
		unreadHere bool
		other      bool
		// the state as why/rules: way way; empty for none
		want string
	}{
		{name: "nothing for sale, one fits, another computer", entries: []*InferModelsEntry{local(InferPullFileAbsent, "")}, other: true,
			want: "none_yet/: download plans computer"},
		{name: "a download that began", entries: []*InferModelsEntry{local(InferPullFilePart, "")}, want: "none_yet/: download+ plans"},
		{name: "none fits this device", entries: []*InferModelsEntry{local(InferPullFileAbsent, "it needs 8 GiB")}, want: "none_yet/: plans"},
		{name: "the list didn't read", unread: true, want: "unread/: plans"},
		{name: "the network's rules", refused: []string{"floor"}, entries: []*InferModelsEntry{private("the floor")}, want: "rules/network: plans"},
		{name: "the person's own setting", refused: []string{"floor", "allow"}, entries: []*InferModelsEntry{private("not allowed")}, want: "rules/person: plans"},
		{name: "a policy that covers none", refused: []string{"policy"}, entries: []*InferModelsEntry{private("no policy")}, want: "none_yet/: plans"},
		{name: "a model on this device", entries: []*InferModelsEntry{local(InferPullFileWhole, "")}},
		{name: "a private model", entries: []*InferModelsEntry{private("")}},
		{name: "one that waits for a connection", entries: []*InferModelsEntry{{Name: "chutes-model", Kind: InferCatalogKindTee,
			Unavailable: inferNeedsConnectionMessage, NeedsConnection: true}}},
		{name: "a part of the list", filter: &InferModelsFilter{Local: true}},
		{name: "a task's list", filter: &InferModelsFilter{Task: "chat"}, want: "none_yet/: plans"},
		{name: "files that weren't read", unreadHere: true},
	} {
		catalog := &InferCatalog{remoteUnread: test.unread, remoteRefused: test.refused}
		listing := &InferModelsListing{Entries: test.entries, Recommended: "local-small"}
		state := inferNoModelOf(catalog, test.filter, listing, !test.unreadHere, func() bool { return test.other })
		got := ""
		if state != nil {
			words := []string{}
			for _, way := range state.Ways {
				word := way.Way
				if way.Way == InferNoModelWayDownload && (way.Model != "local-small" || way.ByteCount != 3_000_000_000) {
					t.Errorf("%s: the download is %+v", test.name, way)
				}
				if way.Started {
					word += "+"
				}
				words = append(words, word)
			}
			got = state.Why + "/" + state.Rules + ": " + strings.Join(words, " ")
		}
		if got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
}
