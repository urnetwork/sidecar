//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
)

const agentxStagingDirectory = "program-agentx"

// The shared memory allowance for raw payloads retained during one archive operation.
type agentxStagingSettings struct {
	// Bytes of retained raw payload buffer capacity per operation. Non-positive spills every nonempty payload.
	MemoryMaxByteCount int64
}

// Supplies the default staging budget for one archive operation.
func defaultAgentxStagingSettings() *agentxStagingSettings {
	return &agentxStagingSettings{MemoryMaxByteCount: 1024 * 1024}
}

// Owns the raw payloads of one archive operation in memory and, as needed, in a private sealed scratch namespace.
// The caller holds the enrolled-state lease through the operation and disposal. Close can retry a failed disposal.
type agentxStaging struct {
	stateLock sync.Mutex
	used      bool
	ctx       context.Context
	budget    *BlobBudget
	parent    SidecarStore
	name      string
	store     *agentxStagingStore
	payloads  []*Blob
}

// Remembers whether a writer may have left files, including writers that failed before handing back a blob.
type agentxStagingStore struct {
	SidecarStore
	touched bool
}

// Marks the store for cleanup before opening a writer, since even a failed attempt can leave files.
func (self *agentxStagingStore) Create(name string) (SidecarStoreWriter, error) {
	self.touched = true
	return self.SidecarStore.Create(name)
}

// Takes the caller's leased network store. Without a native disk backend only memory staging is available.
func newAgentxStaging(store SidecarStore, settings *agentxStagingSettings) (*agentxStaging, error) {
	if settings == nil {
		settings = defaultAgentxStagingSettings()
	}
	stage := &agentxStaging{budget: NewBlobBudget(settings.MemoryMaxByteCount)}
	if store == nil {
		return stage, nil
	}
	sealed, ok := store.(*sealedStore)
	if !ok || sealed == nil || sealed.networkId == nil {
		return nil, agentxRefusal("archive staging store")
	}
	if _, ok := sealed.instance.backend.(interface{ agentxDiskScratch() }); !ok {
		return stage, nil
	}
	parent, err := scratchStoreOf(sealed).Directory(agentxStagingDirectory, agentxStagingDirectory)
	if err != nil {
		return nil, agentxRefusal("archive staging store")
	}
	name := strings.ToLower(rand.Text())
	scoped, err := parent.Directory(name, "")
	if err != nil {
		return nil, agentxRefusal("archive staging store")
	}
	stage.parent, stage.name = parent, name
	stage.store = &agentxStagingStore{SidecarStore: scoped}
	return stage, nil
}

// Claims this staging area for one operation unless its context is already canceled.
func (self *agentxStaging) begin(ctx context.Context) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.used {
		return agentxRefusal("archive staging already used")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	self.used, self.ctx = true, ctx
	return nil
}

// Releases the payloads and reports cleanup failures alongside cancellation or the operation error.
func (self *agentxStaging) finish(err error) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	cleanupErr := self.dispose()
	if canceled := self.ctx.Err(); canceled != nil {
		err = canceled
	}
	self.ctx = nil
	return errors.Join(err, cleanupErr)
}

// Releases this operation's namespace. Read and write do this before they return. A caller can retry a failed cleanup.
func (self *agentxStaging) Close() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.ctx != nil {
		return agentxRefusal("archive staging active")
	}
	self.used = true
	return self.dispose()
}

// Takes the remaining paths only from this operation's private namespace, including failed partial commits.
func (self *agentxStaging) dispose() error {
	for _, payload := range self.payloads {
		payload.Close()
	}
	self.payloads = nil
	if self.store == nil || !self.store.touched {
		return nil
	}
	entries, err := self.store.List("")
	if err != nil {
		return agentxRefusal("archive staging cleanup")
	}
	failed := false
	for _, entry := range entries {
		if err := self.store.Remove(entry.Name); err != nil {
			failed = true
		}
	}
	if failed {
		return agentxRefusal("archive staging cleanup")
	}
	if err := self.store.Remove(strings.TrimSuffix(blobDirectory, "/")); err != nil {
		return agentxRefusal("archive staging cleanup")
	}
	if err := self.parent.Remove(self.name); err != nil {
		return agentxRefusal("archive staging cleanup")
	}
	self.store.touched = false
	return nil
}

// Gives import a fully checked definition. The raw staging budget excludes decoder buffers and the returned definition.
func (self *agentxStaging) read(ctx context.Context, input io.Reader, settings *ProgramSettings) (archive *agentxArchive, err error) {
	if err := self.begin(ctx); err != nil {
		return nil, err
	}
	defer func() {
		err = self.finish(err)
		if err != nil {
			archive = nil
		}
	}()
	return readAgentxStagedArchive(input, settings, self)
}

// Completes all codec checks before writing gzip bytes to output. The caller owns the destination and its publication.
func (self *agentxStaging) write(ctx context.Context, output io.Writer, program *Program, created time.Time,
	prepared *agentxPreparedMembers, settings *ProgramSettings) (err error) {
	if err := self.begin(ctx); err != nil {
		return err
	}
	defer func() { err = self.finish(err) }()
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	limits := *settings
	archive, err := self.capture(limits.CompressedMaxByteCount, func(dst io.Writer) error {
		return encodeAgentxPreparedDefinitionTo(dst, program, created, prepared, &limits, self)
	})
	if err != nil {
		return err
	}
	return archive.copyTo(output)
}

// Retains bytes within the shared capacity budget, moving a payload to sealed scratch when its buffer no longer fits.
func (self *agentxStaging) capture(limit int64, write func(io.Writer) error) (*agentxStagedPayload, error) {
	var store SidecarStore
	if self.store != nil {
		store = self.store
	}
	writer := NewBlobWriter(store, self.budget)
	writer.SetLimit(max(0, limit))
	defer writer.Abort()
	digest := sha256.New()
	if err := write(io.MultiWriter(agentxStagingWriter{ctx: self.ctx, writer: writer}, digest)); err != nil {
		return nil, err
	}
	if err := self.ctx.Err(); err != nil {
		return nil, err
	}
	payload, err := writer.Blob()
	if err != nil {
		return nil, agentxRefusal("archive staging write")
	}
	self.payloads = append(self.payloads, payload)
	staged := &agentxStagedPayload{ctx: self.ctx, blob: payload}
	digest.Sum(staged.digest[:0])
	return staged, nil
}

// Connects the operation's context to the blob writer for one payload.
type agentxStagingWriter struct {
	ctx    context.Context
	writer *BlobWriter
}

// Checks cancellation before each write and reports storage errors as archive refusals.
func (self agentxStagingWriter) Write(p []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := self.writer.Write(p)
	if err != nil {
		return n, agentxRefusal("archive staging write")
	}
	return n, nil
}

// Wraps a payload reader with the archive operation's cancellation check.
type agentxContextReader struct {
	ctx    context.Context
	reader io.Reader
}

// Stops before the next underlying read if the operation was canceled.
func (self agentxContextReader) Read(p []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(p)
}

// Pairs a retained blob with the digest of the bytes supplied at capture.
type agentxStagedPayload struct {
	ctx    context.Context
	blob   *Blob
	digest [sha256.Size]byte
}

// Verifies a complete traversal against the bytes captured by this operation.
func (self *agentxStagedPayload) read(read func(io.Reader) error) error {
	reader := self.blob.Reader()
	defer reader.Close()
	digest := sha256.New()
	if err := read(io.TeeReader(agentxContextReader{ctx: self.ctx, reader: reader}, digest)); err != nil {
		return err
	}
	var measured [sha256.Size]byte
	digest.Sum(measured[:0])
	if measured != self.digest {
		return agentxRefusal("archive staging digest")
	}
	return self.ctx.Err()
}

// Copies the payload to its destination and checks the digest after the last byte is written.
func (self *agentxStagedPayload) copyTo(dst io.Writer) error {
	return self.read(func(reader io.Reader) error {
		if _, err := io.Copy(dst, reader); err != nil {
			return agentxReadError(err, "archive staging copy")
		}
		return nil
	})
}
