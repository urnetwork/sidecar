package skillpack

import (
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

// What the release keys sign for a pack, by itself and for nothing else.
const StatementContext = "urnetwork-skill-pack-1"

const statementFormat = 1

// One published pack. It says which files make it up, and its counter is higher than that of every pack before it.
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
	if self.Format != statementFormat || self.Counter == 0 || self.MadeMillis <= 0 || len(self.Files) == 0 {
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

// The statement's bytes, which are what is signed and published.
func (self *Statement) Encode(settings *Settings) ([]byte, error) {
	if err := self.check(settings); err != nil {
		return nil, err
	}
	return json.Marshal(self)
}

func statementMessage(statement []byte) []byte {
	return append([]byte(StatementContext+"\x00"), statement...)
}

// Reads a statement with its signatures, in the form of the release's .sigs files: one of each kind of the release keys
// has to be good. counter is the highest the caller has taken, 0 for none, and now its clock.
func Verify(statement []byte, signatures []byte, keys releasesig.Keys, counter uint64, now time.Time, settings *Settings) (*Statement, error) {
	lines, err := releasesig.ParseSigs(signatures)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStatement, err)
	}
	classic, quantum := false, false
	for _, line := range lines {
		switch line.Name {
		case releasesig.Ed25519Name:
			for _, key := range keys.Ed25519 {
				classic = classic || releasesig.KeyId(line.Name, key) == line.KeyId && len(line.Signature) == ed25519.SignatureSize && ed25519.Verify(key, statementMessage(statement), line.Signature)
			}
		case releasesig.MlDsa87Name:
			for _, key := range keys.MlDsa87 {
				quantum = quantum || releasesig.KeyId(line.Name, key.Bytes()) == line.KeyId && len(line.Signature) == mldsa.MLDSA87SignatureSize &&
					mldsa.Verify(key, statement, line.Signature, &mldsa.Options{Context: StatementContext}) == nil
			}
		}
	}
	if !classic || !quantum {
		return nil, ErrStatement
	}
	read := &Statement{}
	if err := json.Unmarshal(statement, read); err != nil {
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

// Signs a statement with one key of each kind, for the release Mac's tool and for tests.
func Sign(statement []byte, classic ed25519.PrivateKey, quantum *mldsa.PrivateKey) ([]byte, error) {
	signature, err := quantum.Sign(nil, statement, &mldsa.Options{Context: StatementContext})
	if err != nil {
		return nil, err
	}
	public := classic.Public().(ed25519.PublicKey)
	return releasesig.RenderSigs([]releasesig.SigLine{
		{Name: releasesig.Ed25519Name, KeyId: releasesig.KeyId(releasesig.Ed25519Name, public), Signature: ed25519.Sign(classic, statementMessage(statement))},
		{Name: releasesig.MlDsa87Name, KeyId: releasesig.KeyId(releasesig.MlDsa87Name, quantum.PublicKey().Bytes()), Signature: signature},
	}), nil
}
