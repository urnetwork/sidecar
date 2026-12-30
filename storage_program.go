//go:build !sidecar_http && !ios_extension

// Two programs of one origin share the storage of ur.io's page: the page's own, which holds the keys, and one that has the
// store (storage_held.go), since one with both is too large. They run in the same Worker and talk over byte streams that the
// host gives them, each a net.Conn:
//
//	storage_program_page.go   the page's side: a StorageKeeper whose stores are the other program's
//	storage_program_serve.go  the store's side: the stores that this program keeps (storage_held_local.go), for the page's
//
// Both come from one build, so nothing here is a format that another release reads. A stream starts with a length and a
// storageProgramOpen. Then it is either evs/store's own, a peer's stream to a store, or HTTP/1.1 to the other side:
//
//	POST /call/<name>  JSON in, and out storageProgramLines: how far it is, then the answer. A line "held" says that the
//	                   other side now has what the call asked for, as long as the answer's body stays open: a store, a
//	                   disk or a checked export. So when one of the programs ends, the other one hears it
//	/folder            a file of the folder that an export goes to or comes from (storage_program_folder.go)
//	/mount/<id>/       a request to one of the Sidecar's own routes on a store, with its peer in a header
//
// The ids are the page's. No key crosses, as nothing behind StorageKeeper has one.

package sidecar

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
)

const (
	storageProgramUrl        = "http://storage"
	storageProgramCallPath   = "/call/"
	storageProgramFolderPath = "/folder"
	storageProgramMountPath  = "/mount/"
	// what a stream's first message is at most
	storageProgramOpenMaxByteCount = 64 * 1024
	// the streams kept for the next call
	storageProgramIdleStreamCount = 8
)

var (
	// The store's program isn't in this browser yet and can't be fetched now.
	ErrStorageProgramOffline = errors.New("storage: the storage's program could not be loaded")
	// The site has a newer release than this page, which has to be loaded again.
	ErrStorageProgramOutdated = errors.New("storage: the page has to be loaded again")
)

// Opens a stream to the other program. Its error says why there is none.
type StorageProgramDial func(ctx context.Context) (net.Conn, error)

// A stream's first message: a peer's stream to a store, a connection to an address for one of the page's Sidecars
// (cloud_program.go), or neither for HTTP.
type storageProgramOpen struct {
	StoreId *Id          `json:"store_id,omitempty"`
	Peer    *StoragePeer `json:"peer,omitempty"`
	HostId  *Id          `json:"host_id,omitempty"`
	Address string       `json:"address,omitempty"`
}

// One line of a call's answer.
type storageProgramLine struct {
	Progress json.RawMessage      `json:"progress,omitempty"`
	Held     json.RawMessage      `json:"held,omitempty"`
	Result   json.RawMessage      `json:"result,omitempty"`
	Error    *storageProgramError `json:"error,omitempty"`
}

// What the callers compare an error with, so that it stays itself on the other side.
var storageProgramErrors = []error{
	context.Canceled, context.DeadlineExceeded, fs.ErrNotExist,
	ErrStorageHeld, ErrStorageUnsupported, ErrStorageDiskFull, ErrStorageFailed, ErrStorageClosed, ErrStorageServiceClosed,
	ErrStorageFormat, ErrStorageDamaged, ErrStorageStoreUnreachable, ErrStorageRefused, ErrStorageFolderName,
	ErrStoragePeerRefused, ErrStoragePeerUnknown, ErrStoreOpenInvalid,
	ErrStorageExportInvalid, ErrStorageExportIncomplete, ErrStorageExportHeld, ErrStorageExportHoldLost, ErrStorageExportReadOnly,
	ErrStorageRecoveryAbsent, ErrStorageRecoveryOther, ErrStorageRecoveryUnfinished, errStorageRecoveryAloneUnfinished,
	ErrStorageRecoveryLogPending, ErrStorageRecoveryClosed,
	ErrStorageRecoverMembers, ErrStorageRecoverIndexer, ErrStorageRecoverInUse, ErrStorageRecoverKnown, ErrStorageRecoverNoCode,
	ErrStorageRecoverCodeReplaced, ErrStorageRecoverCodeUnknown, ErrStorageRecoverUnfiled, ErrStorageRecoverWaits,
	ErrStorageRecoverOtherHolder, ErrStorageRecoverElsewhere, ErrStorageRecoverSignedIn,
	ErrConfigReplay, ErrConfigHeadUnavailable, ErrConfigRunRefused, ErrConfigRefused, ErrConfigSequencerGenesisMissing,
	ErrConfigFork, ErrConfigHandoffNotStarted, ErrConfigHandoffLog, ErrConfigHostedLog, ErrConfigNotYetHosted, ErrConfigHostedNotConnected,
	errStorageGateBehind, errIslandPairingUnpairExpired, ErrSidecarActState, ErrSidecarApiNoToken, ErrMailRemoteWakeNoIsland, errInvalidSettings,
	ErrCloud, ErrSidecarNoIdentity,
}

// An error as it crosses: its text, and which of storageProgramErrors it is.
type storageProgramError struct {
	Text string                 `json:"text"`
	Is   []int                  `json:"is,omitempty"`
	Api  *SidecarApiError       `json:"api,omitempty"`
	Fork *ConfigHostedForkError `json:"fork,omitempty"`
	// a refusal of a cloud's adapter (cloud_program.go)
	Cloud *CloudError `json:"cloud,omitempty"`
}

// The error as it crosses between the programs, nil for none.
func newStorageProgramError(err error) *storageProgramError {
	if err == nil {
		return nil
	}
	crossing := &storageProgramError{Text: err.Error()}
	for i, known := range storageProgramErrors {
		if errors.Is(err, known) {
			crossing.Is = append(crossing.Is, i)
		}
	}
	errors.As(err, &crossing.Api)
	errors.As(err, &crossing.Fork)
	errors.As(err, &crossing.Cloud)
	return crossing
}

// The error on the side that asked, nil for none.
func (self *storageProgramError) err() error {
	if self == nil {
		return nil
	}
	failure := &storageProgramFailure{text: self.Text}
	for _, i := range self.Is {
		if 0 <= i && i < len(storageProgramErrors) {
			failure.is = append(failure.is, storageProgramErrors[i])
		}
	}
	if self.Api != nil {
		failure.is = append(failure.is, self.Api)
	}
	if self.Fork != nil {
		failure.is = append(failure.is, self.Fork)
	}
	if self.Cloud != nil {
		failure.is = append(failure.is, self.Cloud)
	}
	return failure
}

// An error that the other side answered.
type storageProgramFailure struct {
	text string
	is   []error
}

// See error.
func (self *storageProgramFailure) Error() string {
	return self.text
}

// The refusal beneath, where one is.
func (self *storageProgramFailure) Unwrap() []error {
	return self.is
}

// How a call says how far it is, and that what it asked for is held.
type storageProgramTell struct {
	progress func(value any)
	held     func(value any)
}

// One call that a side answers. It runs until it returns or its caller gives up, which ends ctx.
type storageProgramCall func(ctx context.Context, body []byte, tell *storageProgramTell) (any, error)

// A call that reads its arguments first.
func storageProgramCallOf[A any](call func(ctx context.Context, args *A, tell *storageProgramTell) (any, error)) storageProgramCall {
	return func(ctx context.Context, body []byte, tell *storageProgramTell) (any, error) {
		args := new(A)
		if err := json.Unmarshal(body, args); err != nil {
			return nil, err
		}
		return call(ctx, args, tell)
	}
}

// One program's side: what it asks of the other, and what it answers.
type storageProgramSide struct {
	dial      StorageProgramDial
	transport *http.Transport
	listener  *storageStreamListener
	calls     map[string]storageProgramCall
	// a stream that isn't HTTP, nil where the other side opens none
	serveStream func(conn net.Conn, open *storageProgramOpen)
	// everything but the calls
	serveOther http.Handler
}

// Its calls are the caller's to fill before the first stream.
func newStorageProgramSide(dial StorageProgramDial) *storageProgramSide {
	self := &storageProgramSide{dial: dial, listener: newStorageStreamListener(), calls: map[string]storageProgramCall{}}
	self.transport = &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return self.open(ctx, &storageProgramOpen{})
		},
		MaxIdleConnsPerHost: storageProgramIdleStreamCount,
		DisableCompression:  true,
	}
	server := &http.Server{Handler: self}
	go func() { _ = server.Serve(self.listener) }()
	return self
}

// A stream to the other side, its first message written.
func (self *storageProgramSide) open(ctx context.Context, open *storageProgramOpen) (net.Conn, error) {
	body, err := json.Marshal(open)
	if err != nil {
		return nil, err
	}
	conn, err := self.dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	_, err = conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// Serves a stream that the other side opened, until its end or, for HTTP, until its first message is read.
func (self *storageProgramSide) serveConn(conn net.Conn) {
	open, err := readStorageProgramOpen(conn)
	switch {
	case err != nil, (open.StoreId != nil || open.HostId != nil) && self.serveStream == nil:
		conn.Close()
	case open.StoreId != nil, open.HostId != nil:
		self.serveStream(conn, open)
	default:
		if self.listener.handoff(conn) != nil {
			conn.Close()
		}
	}
}

// Reads the first message of a connection, refusing one that is too long.
func readStorageProgramOpen(conn net.Conn) (*storageProgramOpen, error) {
	var length [4]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	byteCount := binary.BigEndian.Uint32(length[:])
	if storageProgramOpenMaxByteCount < byteCount {
		return nil, ErrStoreOpenInvalid
	}
	body := make([]byte, byteCount)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	open := &storageProgramOpen{}
	return open, json.Unmarshal(body, open)
}

// See http.Handler.
func (self *storageProgramSide) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	name, isCall := strings.CutPrefix(request.URL.Path, storageProgramCallPath)
	if !isCall {
		self.serveOther.ServeHTTP(w, request)
		return
	}
	call := self.calls[name]
	body, err := io.ReadAll(request.Body)
	if call == nil || err != nil {
		http.NotFound(w, request)
		return
	}
	var writeLock sync.Mutex
	write := func(line *storageProgramLine) {
		data, err := json.Marshal(line)
		if err != nil {
			data, _ = json.Marshal(&storageProgramLine{Error: newStorageProgramError(err)})
		}
		writeLock.Lock()
		defer writeLock.Unlock()
		_, _ = w.Write(append(data, '\n'))
		_ = http.NewResponseController(w).Flush()
	}
	raw := func(value any) json.RawMessage {
		data, err := json.Marshal(value)
		if err != nil {
			return nil
		}
		return data
	}
	result, err := call(request.Context(), body, &storageProgramTell{
		progress: func(value any) { write(&storageProgramLine{Progress: raw(value)}) },
		held:     func(value any) { write(&storageProgramLine{Held: raw(value)}) },
	})
	if err != nil {
		write(&storageProgramLine{Error: newStorageProgramError(err)})
		return
	}
	data, err := json.Marshal(result)
	write(&storageProgramLine{Result: data, Error: newStorageProgramError(err)})
}

// What the other side answers to name, into result unless that is nil. progress hears each line of how far it is.
func (self *storageProgramSide) call(ctx context.Context, name string, args any, result any, progress func(data json.RawMessage)) error {
	return self.read(ctx, name, args, func(line *storageProgramLine) error {
		switch {
		case line.Progress != nil && progress != nil:
			progress(line.Progress)
		case line.Result != nil && result != nil:
			return json.Unmarshal(line.Result, result)
		}
		return nil
	})
}

// What the other side holds for this one, until release or until that program ends.
type storageProgramHold struct {
	ctx     context.Context
	release context.CancelFunc
}

// Asks for something that the other side then holds: what it says of it goes into held.
func (self *storageProgramSide) hold(ctx context.Context, name string, args any, held any, progress func(data json.RawMessage)) (*storageProgramHold, error) {
	callCtx, release := context.WithCancel(context.Background())
	endedCtx, ended := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, release)
	answered := make(chan error, 1)
	go func() {
		defer ended()
		defer release()
		err := self.read(callCtx, name, args, func(line *storageProgramLine) error {
			switch {
			case line.Progress != nil && progress != nil:
				progress(line.Progress)
			case line.Held != nil:
				err := json.Unmarshal(line.Held, held)
				if err == nil {
					answered <- nil
				}
				return err
			}
			return nil
		})
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		select {
		case answered <- err:
		default:
		}
	}()
	if err := <-answered; err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	return &storageProgramHold{ctx: endedCtx, release: release}, nil
}

// Reads the answer's lines to its last one. A store whose program can't be reached is ErrStorageStoreUnreachable.
func (self *storageProgramSide) read(ctx context.Context, name string, args any, visit func(line *storageProgramLine) error) error {
	body, err := json.Marshal(args)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, storageProgramUrl+storageProgramCallPath+name, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	response, err := self.transport.RoundTrip(request)
	if err != nil {
		return storageProgramUnreachable(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s answered %d", ErrStorageStoreUnreachable, name, response.StatusCode)
	}
	lines := bufio.NewReader(response.Body)
	// the stream serves the next call once this answer is read to its end, which follows its last line at once
	answered := func() { _, _ = io.Copy(io.Discard, lines) }
	for {
		data, err := lines.ReadBytes('\n')
		if err != nil {
			return storageProgramUnreachable(ctx, err)
		}
		line := &storageProgramLine{}
		if err := json.Unmarshal(data, line); err != nil {
			return err
		}
		if line.Error != nil {
			answered()
			return line.Error.err()
		}
		if err := visit(line); err != nil {
			return err
		}
		if line.Result != nil {
			answered()
			return nil
		}
	}
}

// A stream's error, or ctx's once that ended.
func storageProgramUnreachable(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("%w: %w", ErrStorageStoreUnreachable, err)
}

// What one side holds for the other, by its id.
type storageProgramHeld[T any] struct {
	stateLock sync.Mutex
	values    map[Id]T
}

// Keeps value under id.
func (self *storageProgramHeld[T]) set(id Id, value T) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.values == nil {
		self.values = map[Id]T{}
	}
	self.values[id] = value
}

// Forgets what is kept under id.
func (self *storageProgramHeld[T]) remove(id Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.values, id)
}

// ErrStorageServiceClosed for one that isn't held any more.
func (self *storageProgramHeld[T]) get(id Id) (T, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.values[id]
	if !ok {
		return value, ErrStorageServiceClosed
	}
	return value, nil
}
