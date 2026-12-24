// Go's checksum database, sum.golang.org: a signed log of the checksum of every public module version, read by
// golang.org/x/mod's own client, which checks the log's signature and that each record is in it. Its answers come
// through the proxy's mirror; whoever serves them, the signature is the database's.
//
// Go 1.27.5 also demands the database's second signature, ML-DSA-44, against a computer that can break Ed25519
// (cmd/go/internal/modfetch/key.go). golang.org/x/mod's releases don't read that kind of key yet, so it is checked here,
// as cmd/go's own copy of that module does it (sumdb/note/mldsa.go).

package goapp

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// The database's keys as Go 1.27.5 holds them.
const checksumDbKey = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"

// The algorithm byte of an ML-DSA-44 key.
const noteAlgorithmMldsa44 = 6

// One build's reader of the database. Safe for concurrent use.
type checksumDb struct {
	settings *BuildSettings
	fetcher  ModuleFetcher
	store    ModuleStore
	// the name in the first key
	name string
	// nil checks the first signature alone
	secondVerifier note.Verifier

	client func() *sumdb.Client

	stateLock sync.Mutex
	// the call's context, which the client's interface has no place for. One build has one
	ctx context.Context
	// the last thing the client called a lie of the server's
	securityMessage string
	latest          []byte
}

func newChecksumDb(settings *BuildSettings, fetcher ModuleFetcher, store ModuleStore) (*checksumDb, error) {
	name, _, _ := strings.Cut(settings.ChecksumDbKey, "+")
	db := &checksumDb{settings: settings, fetcher: fetcher, store: store, name: name}
	if settings.ChecksumDbSecondKey != "" {
		secondVerifier, err := newMldsaVerifier(settings.ChecksumDbSecondKey)
		if err != nil {
			return nil, fmt.Errorf("the checksum database's second key: %w", err)
		}
		db.secondVerifier = secondVerifier
	}
	db.client = sync.OnceValue(func() *sumdb.Client { return sumdb.NewClient((*checksumDbOps)(db)) })
	return db, nil
}

// The checksum of a module version, or of its go.mod for a version that ends with /go.mod.
func (self *checksumDb) lookup(ctx context.Context, modulePath string, version string) (string, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.ctx = ctx
	}()
	lines, err := self.client().Lookup(modulePath, version)
	if err != nil {
		securityMessage := func() string {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.securityMessage
		}()
		if securityMessage != "" {
			return "", fmt.Errorf("%w: %s", err, securityMessage)
		}
		return "", err
	}
	for _, line := range lines {
		if sum, ok := strings.CutPrefix(line, modulePath+" "+version+" "); ok {
			return strings.TrimSpace(sum), nil
		}
	}
	return "", errors.New("it has no checksum of this version")
}

// The client's outside, on the same object. sumdb.ClientOps says what each does.
type checksumDbOps checksumDb

var _ sumdb.ClientOps = (*checksumDbOps)(nil)

func (self *checksumDbOps) context() context.Context {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ctx
}

func (self *checksumDbOps) ReadRemote(remotePath string) ([]byte, error) {
	content, err := self.fetcher.FetchModuleUrl(self.context(), self.settings.ModuleProxyUrl+"/sumdb/"+self.name+remotePath, self.settings.ModuleRecordMaxByteCount)
	if err != nil {
		return nil, &ModuleFetchError{Err: err}
	}
	if strings.HasPrefix(remotePath, "/lookup/") {
		if err := (*checksumDb)(self).checkSecondSignature(content); err != nil {
			return nil, err
		}
	}
	return content, nil
}

func (self *checksumDbOps) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(self.settings.ChecksumDbKey), nil
	}
	latest := func() []byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.latest
	}()
	if latest != nil {
		return latest, nil
	}
	content, err := self.store.ReadModuleFile(self.context(), "sumdb/"+file)
	if errors.Is(err, fs.ErrNotExist) {
		return []byte{}, nil
	}
	return content, err
}

func (self *checksumDbOps) WriteConfig(file string, old []byte, new []byte) error {
	conflict := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.latest != nil && !bytes.Equal(self.latest, old) {
			return true
		}
		self.latest = new
		return false
	}()
	if conflict {
		return sumdb.ErrWriteConflict
	}
	return self.store.WriteModuleFile(self.context(), "sumdb/"+file, new)
}

// A kept record was checked when it came, and the client checks its place in the signed log again.
func (self *checksumDbOps) ReadCache(file string) ([]byte, error) {
	content, err := self.store.ReadModuleFile(self.context(), "sumdb/cache/"+file)
	if err == nil && strings.Contains(file, "/lookup/") {
		err = (*checksumDb)(self).checkSecondSignature(content)
	}
	return content, err
}

func (self *checksumDbOps) WriteCache(file string, content []byte) {
	// losing a cached record costs a download
	self.store.WriteModuleFile(self.context(), "sumdb/cache/"+file, content)
}

func (self *checksumDbOps) Log(message string) {}

func (self *checksumDbOps) SecurityError(message string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.securityMessage = message
}

// Holds the signed tree head of a lookup's answer to the second key.
func (self *checksumDb) checkSecondSignature(lookup []byte) error {
	if self.secondVerifier == nil {
		return nil
	}
	_, _, treeMessage, err := tlog.ParseRecord(lookup)
	if err != nil {
		return err
	}
	if _, err := note.Open(treeMessage, note.VerifierList(self.secondVerifier)); err != nil {
		return fmt.Errorf("the second signature: %w", err)
	}
	return nil
}

// A note.Verifier of an ML-DSA-44 key.
type mldsaVerifier struct {
	name string
	hash uint32
	key  *mldsa.PublicKey
}

// Reads a verifier key as note.NewVerifier does: a name, a hash and an encoded key, joined by plus signs.
func newMldsaVerifier(encoded string) (*mldsaVerifier, error) {
	name, rest, _ := strings.Cut(encoded, "+")
	hashText, keyText, _ := strings.Cut(rest, "+")
	hash, err := strconv.ParseUint(hashText, 16, 32)
	if err != nil {
		return nil, err
	}
	keyBytes, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil {
		return nil, err
	}
	if len(keyBytes) == 0 || keyBytes[0] != noteAlgorithmMldsa44 {
		return nil, errors.New("not an ML-DSA-44 key")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA44(), keyBytes[1:])
	if err != nil {
		return nil, err
	}
	return &mldsaVerifier{name: name, hash: uint32(hash), key: key}, nil
}

func (self *mldsaVerifier) Name() string    { return self.name }
func (self *mldsaVerifier) KeyHash() uint32 { return self.hash }

// A signature is its time and ML-DSA's own, over the tree head in the binary form of c2sp.org/tlog-cosignature.
func (self *mldsaVerifier) Verify(message []byte, signature []byte) bool {
	const timeByteCount = 8
	if len(signature) != timeByteCount+mldsa.MLDSA44SignatureSize {
		return false
	}
	time := binary.BigEndian.Uint64(signature)
	if math.MaxInt64 < time {
		return false
	}
	// the tree head: the log's name, its size and its hash, one line each, and nothing after them
	lines := strings.Split(string(message), "\n")
	if len(lines) != 4 || lines[3] != "" || len(lines[0]) == 0 || 255 < len(lines[0]) || len(self.name) == 0 || 255 < len(self.name) {
		return false
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || size <= 0 || lines[1] != strconv.FormatInt(size, 10) {
		return false
	}
	hash, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(hash) != tlog.HashSize || lines[2] != base64.StdEncoding.EncodeToString(hash) {
		return false
	}
	signed := []byte("subtree/v1\n\x00")
	signed = append(signed, byte(len(self.name)))
	signed = append(signed, self.name...)
	signed = binary.BigEndian.AppendUint64(signed, time)
	signed = append(signed, byte(len(lines[0])))
	signed = append(signed, lines[0]...)
	// the whole tree: from its first record to its size
	signed = binary.BigEndian.AppendUint64(signed, 0)
	signed = binary.BigEndian.AppendUint64(signed, uint64(size))
	signed = append(signed, hash...)
	return mldsa.Verify(self.key, signed, signature[timeByteCount:], nil) == nil
}
