//go:build !ios_extension && !sidecar_http

package sidecar

// A direct model's request form, from its seller's half to the Harness.

import "testing"

// A half whose provider speaks Messages on one model and Chat Completions on the rest.
type inferFormWordTestHalf struct{ InferProviderHalf }

// Messages for the one model, Chat Completions for any other.
func (self *inferFormWordTestHalf) ApiForm(providerModelId string) InferApiForm {
	if providerModelId == "org/messages" {
		return InferApiMessages
	}
	return InferApiChatCompletions
}

// The Harness learns a direct model's form from its seller's half, through the router's paths; a half that says nothing
// and every other kind keep the form of their kind.
func TestInferDirectFormComesFromItsHalf(t *testing.T) {
	path := &InferDirectPath{settings: DefaultInferSettings(), halves: func(provider string, _ *InferSettings) (InferProviderHalf, error) {
		switch provider {
		case "speaks":
			return &inferFormWordTestHalf{}, nil
		case "silent":
			return struct{ InferProviderHalf }{}, nil
		}
		return nil, newInferError(InferErrorModelRefused, "no half for %s", provider)
	}}
	paths := &inferRemotePaths{paths: map[InferCatalogKind]InferRemotePath{InferCatalogKindDirect: path}}
	for _, row := range []struct {
		kind            InferCatalogKind
		provider, model string
		form            InferApiForm
	}{
		{kind: InferCatalogKindDirect, provider: "speaks", model: "org/messages", form: InferApiMessages},
		{kind: InferCatalogKindDirect, provider: "speaks", model: "org/chat", form: InferApiChatCompletions},
		{kind: InferCatalogKindDirect, provider: "silent", model: "org/messages", form: InferApiChatCompletions},
		{kind: InferCatalogKindDirect, provider: "unknown", model: "org/messages", form: InferApiChatCompletions},
		{kind: InferCatalogKindTee, provider: "speaks", model: "org/messages", form: InferApiChatCompletions},
		{kind: InferCatalogKindPlan, provider: "speaks", model: "org/messages", form: InferApiResponses},
	} {
		entry := &InferCatalogEntry{Kind: row.kind, Provider: row.provider, Remote: &InferRemoteModel{ProviderModelId: row.model}}
		if form := paths.apiForm(entry); form != row.form {
			t.Errorf("%s %s of %s speaks %s, wanted %s", row.kind, row.model, row.provider, form, row.form)
		}
	}
	if form := (*inferRemotePaths)(nil).apiForm(nil); form != InferApiChatCompletions {
		t.Errorf("no entry speaks %s", form)
	}
}
