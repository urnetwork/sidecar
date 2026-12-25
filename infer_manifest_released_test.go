//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// The list holds every model file this build's manifest offers, under the same size and index: a release that lists
// another file and forgets it here would leave the api free to drop a file its apps ask for.
func TestInferReleasedModelFilesHoldTheManifests(t *testing.T) {
	files, err := InferReleasedModelFiles()
	if err != nil {
		t.Fatal(err)
	}
	released := map[string]*InferReleasedModelFile{}
	for _, file := range files {
		released[file.Sha256] = file
	}
	manifest, err := ParseInferManifest(inferManifestJson, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, model := range manifest.Models {
		for _, file := range model.Files {
			count += 1
			entry := released[file.Sha256]
			if entry == nil || entry.ByteCount != file.ByteCount || entry.IndexSha256 != file.IndexSha256 {
				t.Errorf("%s's file %s is not among the released files: %+v", model.Model, file.Sha256, entry)
			}
		}
	}
	if count == 0 {
		t.Fatal("the manifest lists no model file")
	}
}

func TestInferReleasedModelFilesRefuseWhatIsNotWhole(t *testing.T) {
	entry := `{"byte_count":1,"index_sha256":"` + strings.Repeat("a", 64) + `","name":"m","sha256":"` + strings.Repeat("b", 64) + `"}`
	if files, err := parseInferReleasedModelFiles([]byte("[" + entry + "]")); err != nil || len(files) != 1 {
		t.Fatalf("a whole entry: %v, %v", files, err)
	}
	for why, data := range map[string]string{
		"an entry twice":    "[" + entry + "," + entry + "]",
		"no name":           "[" + strings.Replace(entry, `"m"`, `""`, 1) + "]",
		"a short SHA-256":   "[" + strings.Replace(entry, "bb", "b", 1) + "]",
		"a capital SHA-256": "[" + strings.Replace(entry, "bb", "BB", 1) + "]",
		"an unknown member": "[" + strings.Replace(entry, `"name"`, `"label"`, 1) + "]",
		"more after it":     "[" + entry + "] []",
		"a null entry":      "[null]",
		"no list":           "",
	} {
		if files, err := parseInferReleasedModelFiles([]byte(data)); !errors.Is(err, ErrInferManifestInvalid) {
			t.Errorf("%s: %v, %v", why, files, err)
		}
	}
}
