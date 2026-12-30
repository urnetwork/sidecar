package skillpack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/connect/releasesig"
)

// A statement's first line. The release keys sign other texts under the same label, and none of those begins with it: no
// line of a release's SHA256SUMS, and no compute policy (attest_policy_signature.go).
const statementHeader = "ur-skill-pack 1\n"

// The version of a statement that this build reads and makes.
const StatementFormat = 1

// One published pack: which files make it up. Its counter is higher than that of every pack before it. Published as the
// first line and one line of JSON, which are the bytes that both keys sign, as the release tool signs any file.
type Statement struct {
	Format     int              `json:"format"`
	Counter    uint64           `json:"counter"`
	MadeMillis int64            `json:"made_ms"`
	Commit     string           `json:"commit"`
	SkillCount int              `json:"skill_count"`
	Files      []*StatementFile `json:"files"`
}

type StatementFile struct {
	Kind      string `json:"kind"`
	ByteCount int64  `json:"byte_count"`
	Sha256    string `json:"sha256"`
	// Of the file's chunk index, by which each part is checked as it comes (§6.5).
	IndexSha256 string `json:"index_sha256"`
}

// The file of a kind, nil for none.
func (self *Statement) File(kind string) *StatementFile {
	for _, file := range self.Files {
		if file.Kind == kind {
			return file
		}
	}
	return nil
}

var (
	ErrStatement = errors.New("the skill library's statement isn't one the release keys signed")
	// An older or the same pack, which nobody takes in a newer one's place.
	ErrNotNewer = errors.New("the skill library's statement isn't newer than the one here")
)

func isDigest(text string) bool {
	digest, err := hex.DecodeString(text)
	return err == nil && len(digest) == 32 && hex.EncodeToString(digest) == text
}

func (self *Statement) check(settings *Settings) error {
	if self.Format != StatementFormat || self.Counter == 0 || self.MadeMillis <= 0 || len(self.Files) == 0 {
		return ErrStatement
	}
	kinds := []string{}
	for _, file := range self.Files {
		if file == nil || file.Kind == "" || slices.Contains(kinds, file.Kind) || !isDigest(file.Sha256) || !isDigest(file.IndexSha256) || file.ByteCount <= 0 || settings.PackByteCount < file.ByteCount {
			return ErrStatement
		}
		kinds = append(kinds, file.Kind)
	}
	return nil
}

func (self *Statement) Encode(settings *Settings) ([]byte, error) {
	if err := self.check(settings); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(self)
	if err != nil {
		return nil, err
	}
	return slices.Concat([]byte(statementHeader), encoded, []byte("\n")), nil
}

// What is published and what the api answers with: a statement beside its signatures, in one document, so that neither is
// ever read with another's.
type published struct {
	Statement  string `json:"statement"`
	Signatures string `json:"signatures"`
}

// Puts a statement and its signatures together, in the form of a release's own (SHA256SUMS.sigs). It checks nothing.
func Publish(statement []byte, signatures []byte) ([]byte, error) {
	return json.Marshal(&published{Statement: string(statement), Signatures: string(signatures)})
}

// Reads what was published: one of each kind of keys has to have signed it, and a bad signature of a known key refuses
// whatever else is there. counter is the highest the caller has taken, 0 for none, and now its clock.
func Verify(document []byte, keys releasesig.Keys, counter uint64, now time.Time, settings *Settings) (*Statement, error) {
	both := &published{}
	if err := json.Unmarshal(document, both); err != nil {
		return nil, ErrStatement
	}
	statement := []byte(both.Statement)
	encoded, ok := bytes.CutPrefix(statement, []byte(statementHeader))
	if !ok {
		return nil, ErrStatement
	}
	lines, err := releasesig.ParseSigs([]byte(both.Signatures))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStatement, err)
	}
	classic, quantum := false, false
	for _, line := range lines {
		switch line.Name {
		case releasesig.Ed25519Name:
			for _, key := range keys.Ed25519 {
				if releasesig.KeyId(line.Name, key) != line.KeyId {
					continue
				}
				if !ed25519.Verify(key, statement, line.Signature) {
					return nil, ErrStatement
				}
				classic = true
			}
		case releasesig.MlDsa87Name:
			for _, key := range keys.MlDsa87 {
				if releasesig.KeyId(line.Name, key.Bytes()) != line.KeyId {
					continue
				}
				if mldsa.Verify(key, statement, line.Signature, &mldsa.Options{Context: releasesig.ReleaseContext}) != nil {
					return nil, ErrStatement
				}
				quantum = true
			}
		}
	}
	if !classic || !quantum {
		return nil, ErrStatement
	}
	read := &Statement{}
	if err := json.Unmarshal(encoded, read); err != nil {
		return nil, ErrStatement
	}
	if err := read.check(settings); err != nil {
		return nil, err
	}
	if now.Add(settings.ClockSkew).Before(time.UnixMilli(read.MadeMillis)) {
		return nil, ErrStatement
	}
	if read.Counter <= counter {
		return nil, ErrNotNewer
	}
	return read, nil
}
