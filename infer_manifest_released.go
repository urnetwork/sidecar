//go:build !ios_extension && !sidecar_http

// Every model file a release of ur or an app ever pinned (infer_manifest_released.json), which the api has to go on
// serving: a released app asks for its own files by their SHA-256 for as long as it is in use, whatever a later release
// lists. The list only grows. A release that lists another file adds it here, which
// TestInferReleasedModelFilesHoldTheManifests checks, and no entry is ever changed or taken out. The api names the
// entries its config lacks when it starts, and `sidecarctl compute models status` refuses a config without one before it
// is deployed.

package sidecar

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

//go:embed infer_manifest_released.json
var inferManifestReleasedJson []byte

// One model file a release pinned.
type InferReleasedModelFile struct {
	// Its name in the manifest, which labels it only.
	Name string `json:"name"`
	// Its size in bytes, its SHA-256 and its chunk index's, in lowercase hex.
	ByteCount   int64  `json:"byte_count"`
	Sha256      string `json:"sha256"`
	IndexSha256 string `json:"index_sha256"`
}

// Every model file a release ever pinned, this build's among them.
func InferReleasedModelFiles() ([]*InferReleasedModelFile, error) {
	return parseInferReleasedModelFiles(inferManifestReleasedJson)
}

// The list data holds, refused with ErrInferManifestInvalid unless every entry is whole and named once.
func parseInferReleasedModelFiles(data []byte) ([]*InferReleasedModelFile, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	files := []*InferReleasedModelFile{}
	if err := decoder.Decode(&files); err != nil {
		return nil, fmt.Errorf("%w: the released files: %w", ErrInferManifestInvalid, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: more follows the released files", ErrInferManifestInvalid)
	}
	named := map[string]bool{}
	for i, file := range files {
		if file == nil || file.Name == "" || file.ByteCount < 0 ||
			!inferManifestSha256Pattern().MatchString(file.Sha256) || !inferManifestSha256Pattern().MatchString(file.IndexSha256) {
			return nil, fmt.Errorf("%w: released file %d is not whole", ErrInferManifestInvalid, i)
		}
		if named[file.Sha256] {
			return nil, fmt.Errorf("%w: the released file %s twice", ErrInferManifestInvalid, file.Sha256)
		}
		named[file.Sha256] = true
	}
	return files, nil
}
