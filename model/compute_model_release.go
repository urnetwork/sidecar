// The release's tooling around the api's model mirror (DESIGN-COMPUTE §6.5's mirror row, §14.5; DESIGN §4.10; CO-49;
// CSRV-M11-02): the draft manifest, whose model files take their index pins from the mirror before the release is
// signed, and the release's signed SHA256SUMS, which must list a released manifest before the mirror serves its files.
//
// A draft is infer_manifest.json before its index pins: INFER-M11-10's format, every member as a released manifest has
// it, but a model file may lack its index_sha256, which the tooling's index step writes from the mirror. A draft is
// held to every other rule of the format by ParseInferManifest itself: each missing pin stands in as a placeholder no
// index hashes to, derived from the file's SHA-256 so one file keeps one pin, and is cleared again after the parse.
// The pinned draft is written as indented JSON of the same members, and must parse under ParseInferManifest, every
// pin in place, before it is the release's manifest. The release's pipeline signs it after (DESIGN §4.10).
//
// SHA256SUMS is `shasum -a 256`'s text form, as build/all/ursums writes it: one line a file, its lowercase hex SHA-256,
// two spaces and its plain name, each line ended by a newline. A release of ur carries it with two signatures, both
// required, as ur update requires them: Ed25519 and ML-DSA-87, by the keys every app of ours is released with
// (connect's releasesig; owner decision 1149). The mirror serves a released manifest's files only once those signed
// sums list the manifest's own SHA-256, so an unsigned or draft manifest serves nothing.
//
// Every function here is a function of its arguments, so safe for concurrent use.

package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/urnetwork/connect/releasesig"

	"github.com/urnetwork/sidecar"
)

// The label a missing pin's placeholder is derived under.
const computeModelDraftPinLabel = "urnetwork compute model draft pin "

// The line of a release's sums that names it a release of ur, and its version: the archive every release of ur lists
// (build/all/ur/artifacts.txt). The same keys sign the apps' releases, whose sums list none.
var computeModelReleaseArchiveRegex = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?m)^[0-9a-f]{64}  (ur-([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)-linux-amd64\.tar\.gz)$`)
})

// A release's sums or their signatures refused: past their bounds, not shasum's form, not signed by both release keys,
// or not a release of ur's.
var ErrComputeModelReleaseRefused = errors.New("release sums refused")

// The refusal's reason where SHA256SUMS isn't signed by both release keys as a release of ur.
var errComputeModelReleaseSignature = errors.New("SHA256SUMS is not signed by both release keys as a release of ur")

// The manifest data holds, a draft: as sidecar.ParseInferManifest, but a model file may carry no index_sha256, which
// reads empty. Refused with sidecar.ErrInferManifestInvalid as ParseInferManifest refuses.
func ParseComputeModelDraftManifest(data []byte, inferSettings *sidecar.InferSettings) (*sidecar.InferManifest, error) {
	if inferSettings.ManifestMaxByteCount < len(data) {
		return nil, fmt.Errorf("%w: longer than %d bytes", sidecar.ErrInferManifestInvalid, inferSettings.ManifestMaxByteCount)
	}
	// RFC 8785's reading refuses a member twice, invalid UTF-8 and anything after the one value
	if _, err := sidecar.CanonicalJson(data); err != nil {
		return nil, fmt.Errorf("%w: %w", sidecar.ErrInferManifestInvalid, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	manifest := &sidecar.InferManifest{}
	if err := decoder.Decode(manifest); err != nil {
		return nil, fmt.Errorf("%w: does not decode", sidecar.ErrInferManifestInvalid)
	}
	placeholders := map[*sidecar.InferManifestModelFile]bool{}
	for _, model := range manifest.Models {
		if model == nil {
			continue
		}
		for _, file := range model.Files {
			if file != nil && file.IndexSha256 == "" {
				placeholder := sha256.Sum256([]byte(computeModelDraftPinLabel + file.Sha256))
				file.IndexSha256 = hex.EncodeToString(placeholder[:])
				placeholders[file] = true
			}
		}
	}
	held, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("%w: does not encode", sidecar.ErrInferManifestInvalid)
	}
	if _, err := sidecar.ParseInferManifest(held, inferSettings); err != nil {
		return nil, err
	}
	for file := range placeholders {
		file.IndexSha256 = ""
	}
	return manifest, nil
}

// The model files a manifest names, one for each SHA-256, in the order of their first entry: one SHA-256 is one file,
// which the manifest's parse holds to one size and one index pin.
func ComputeModelManifestFiles(manifest *sidecar.InferManifest) []*sidecar.InferManifestModelFile {
	files := []*sidecar.InferManifestModelFile{}
	listed := map[string]bool{}
	for _, model := range manifest.Models {
		if model == nil {
			continue
		}
		for _, file := range model.Files {
			if file == nil || listed[file.Sha256] {
				continue
			}
			listed[file.Sha256] = true
			files = append(files, file)
		}
	}
	return files
}

// The draft's bytes with every model file's index_sha256 set from sha256IndexSha256s, by the file's SHA-256: indented
// JSON with a final newline, held to parse under sidecar.ParseInferManifest. Refused where a file has no pin in the map,
// or already carries another than the map's, so the tooling never moves a pin silently. manifest is left as it was.
func ComputeModelDraftManifestPinned(manifest *sidecar.InferManifest, sha256IndexSha256s map[string]string, inferSettings *sidecar.InferSettings) ([]byte, error) {
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("%w: does not encode", sidecar.ErrInferManifestInvalid)
	}
	pinned := &sidecar.InferManifest{}
	if err := json.Unmarshal(encoded, pinned); err != nil {
		return nil, fmt.Errorf("%w: does not decode", sidecar.ErrInferManifestInvalid)
	}
	for _, model := range pinned.Models {
		if model == nil {
			continue
		}
		for _, file := range model.Files {
			if file == nil {
				continue
			}
			indexSha256, ok := sha256IndexSha256s[file.Sha256]
			if !ok || !computeModelSha256Valid(indexSha256) {
				return nil, computeModelMirrorRefusal("no index pin for %s", file.Sha256)
			}
			if file.IndexSha256 != "" && file.IndexSha256 != indexSha256 {
				return nil, computeModelMirrorRefusal("%s already pins the index %s, and the mirror's is %s", file.Sha256, file.IndexSha256, indexSha256)
			}
			file.IndexSha256 = indexSha256
		}
	}
	data, err := json.MarshalIndent(pinned, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("%w: does not encode", sidecar.ErrInferManifestInvalid)
	}
	data = append(data, '\n')
	if _, err := sidecar.ParseInferManifest(data, inferSettings); err != nil {
		return nil, err
	}
	return data, nil
}

// A release's signed sums, as ur release fetch writes them beside each other.
type ComputeModelReleaseFiles struct {
	// SHA256SUMS; SHA256SUMS.sig, the Ed25519 signature; SHA256SUMS.sigs, both signatures with their keys' ids.
	Sums       []byte
	Signature  []byte
	Signatures []byte
}

// A release's SHA256SUMS whose signatures verified: each file's lowercase hex SHA-256 to the name it is listed under.
type ComputeModelReleaseSums struct {
	sha256Names map[string]string
	names       map[string]bool
}

// The sums of a release of ur, once both of its signatures verify under releaseKeys, releasesig.ReleaseKeys in a build,
// and the sums are shasum's text form: one line a file, a lowercase hex SHA-256, two spaces and a plain name, no name
// twice. Refused with ErrComputeModelReleaseRefused past the settings' bounds, where either signature is missing or
// doesn't verify, where the sums are another app's, and for any line not of that form.
func VerifyComputeModelReleaseSums(files *ComputeModelReleaseFiles, releaseKeys releasesig.Keys, settings *ComputeModelMirrorSettings) (*ComputeModelReleaseSums, error) {
	sums := files.Sums
	if settings.ReleaseSumsMaxByteCount < int64(len(sums)) ||
		settings.ReleaseSignatureMaxByteCount < int64(max(len(files.Signature), len(files.Signatures))) {
		return nil, fmt.Errorf("%w: past %d bytes of sums or %d of a signature file", ErrComputeModelReleaseRefused,
			settings.ReleaseSumsMaxByteCount, settings.ReleaseSignatureMaxByteCount)
	}
	// read before anything is verified, but only as what the check is then held to: these same sums must be signed
	archive := computeModelReleaseArchiveRegex().FindSubmatch(sums)
	if archive == nil {
		return nil, fmt.Errorf("%w: %w: it lists no archive of ur", ErrComputeModelReleaseRefused, errComputeModelReleaseSignature)
	}
	_, err := releasesig.Check(releasesig.Policy{State: releasesig.State2}, releaseKeys, releasesig.Release{
		Version:    string(archive[2]),
		Sha256Sums: sums,
		Sig:        files.Signature,
		Sigs:       files.Signatures,
	}, string(archive[1]))
	if err != nil {
		return nil, fmt.Errorf("%w: %w: %w", ErrComputeModelReleaseRefused, errComputeModelReleaseSignature, err)
	}
	refuse := func(line int, why string) error {
		return fmt.Errorf("%w: line %d %s", ErrComputeModelReleaseRefused, line, why)
	}
	text, ok := bytes.CutSuffix(sums, []byte("\n"))
	if !ok || len(text) == 0 {
		return nil, refuse(1, "is not ended by a newline")
	}
	releaseSums := &ComputeModelReleaseSums{
		sha256Names: map[string]string{},
		names:       map[string]bool{},
	}
	for index, line := range strings.Split(string(text), "\n") {
		sha256Text, name, ok := strings.Cut(line, "  ")
		switch {
		case !ok || !computeModelSha256Valid(sha256Text):
			return nil, refuse(index+1, "is not a lowercase hex SHA-256, two spaces and a name")
		case !computeModelHubSegmentPlain(name) || strings.HasPrefix(name, "."):
			return nil, refuse(index+1, "names no plain file")
		case releaseSums.names[name]:
			return nil, refuse(index+1, "names a file twice")
		}
		releaseSums.names[name] = true
		if _, listed := releaseSums.sha256Names[sha256Text]; !listed {
			releaseSums.sha256Names[sha256Text] = name
		}
	}
	return releaseSums, nil
}

// The name the sums list a file of this lowercase hex SHA-256 under, the first where several files share it; false
// where they list none.
func (self *ComputeModelReleaseSums) Lists(sha256Text string) (string, bool) {
	name, ok := self.sha256Names[sha256Text]
	return name, ok
}
