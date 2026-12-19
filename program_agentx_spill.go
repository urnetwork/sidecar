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

// Writes program's archive to output through bounded staging in this device's enrolled network (§29.8, QD-641): raw
// payloads past ProgramSettings.ArchiveMemoryMaxByteCount spill to a private sealed scratch directory, removed before
// it returns, and output gets no byte until every codec check has passed. Export (PROG-M13-08) owns the review, the
// destination and its publication, and publishes nothing unless this answers nil: a network that changed while it
// wrote refuses after output was written.
func (self *Sidecar) writeProgramAgentx(ctx context.Context, output io.Writer, program *Program, created time.Time,
	prepared *agentxPreparedMembers) error {
	return self.withProgramAgentxStaging(ctx, func(ctx context.Context, stage *agentxStaging, settings *ProgramSettings) error {
		return stage.write(ctx, output, program, created, prepared, settings)
	})
}

// Reads an untrusted archive for import review (PROG-M13-10) through the same bounded staging. It hands on the
// checked definition only once every check has passed, the staging is removed and the device is still enrolled in
// the network the read began in; it writes nothing to the workspace, the vault or a review.
func (self *Sidecar) readProgramAgentx(ctx context.Context, input io.Reader) (*agentxArchive, error) {
	var archive *agentxArchive
	err := self.withProgramAgentxStaging(ctx, func(ctx context.Context, stage *agentxStaging, settings *ProgramSettings) error {
		var err error
		archive, err = stage.read(ctx, input, settings)
		return err
	})
	if err != nil {
		return nil, err
	}
	return archive, nil
}

// Holds the enrolled network for one archive operation: the network it began in on an open instance, the instance
// held off auto-lock, and a context that ends with the caller's or this Sidecar's. The staging lives in that
// network's scratch, which an instance's start empties, so a failed removal is retried once here and otherwise left
// to the next start. The daemon's binding of the network to a running Sidecar is the caller's to hold.
func (self *Sidecar) withProgramAgentxStaging(ctx context.Context,
	operate func(context.Context, *agentxStaging, *ProgramSettings) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	networkId := self.enrolledNetworkId()
	if !self.programAgentxEnrolledIn(networkId) {
		return agentxRefusal("archive network")
	}
	var settings *ProgramSettings
	if self.settings != nil {
		settings = self.settings.Program
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if self.ctx != nil {
		if err := self.ctx.Err(); err != nil {
			return err
		}
		defer context.AfterFunc(self.ctx, cancel)()
	}
	release := self.instance.Hold()
	defer release()
	stage, err := newAgentxStaging(self.instance.Store(networkId), settings)
	if err != nil {
		return err
	}
	err = operate(ctx, stage, settings)
	if closeErr := stage.Close(); err == nil {
		err = closeErr
	}
	// AfterFunc cancels from its own goroutine, so a Sidecar that closed during the operation is read here as well.
	if err == nil && self.ctx != nil {
		err = self.ctx.Err()
	}
	if err == nil && !self.programAgentxEnrolledIn(networkId) {
		err = agentxRefusal("archive network changed")
	}
	return err
}

// Whether this Sidecar is enrolled in networkId on an open instance.
func (self *Sidecar) programAgentxEnrolledIn(networkId *Id) bool {
	if networkId == nil || self.instance == nil {
		return false
	}
	current := self.enrolledNetworkId()
	state, _ := self.instance.State()
	return current != nil && *current == *networkId && state == SidecarInstanceOpen
}

// Owns the raw payloads of one archive operation in memory and, as needed, in a private sealed scratch namespace.
// The caller holds the enrolled network through the operation and disposal (withProgramAgentxStaging). Close can
// retry a failed disposal.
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

// Takes the caller's leased network store and its ArchiveMemoryMaxByteCount. Without a native disk backend only memory
// staging is available, and a payload past that bound is refused.
func newAgentxStaging(store SidecarStore, settings *ProgramSettings) (*agentxStaging, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	stage := &agentxStaging{budget: NewBlobBudget(settings.ArchiveMemoryMaxByteCount)}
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
	return readAgentxForReview(input, settings, self, true)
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
