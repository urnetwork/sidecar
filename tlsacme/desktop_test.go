//go:build !js && (!ios || macos) && !android && !ios_extension && !sidecar_http

package tlsacme

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Only a path read as holding nothing is an absent key file, which a creation may write over: a store that does not
// answer and a file past its bound are ones this desktop cannot read, and no answer names the path.
func TestKeyFileIsAbsentOnlyWhereNoneStands(t *testing.T) {
	path := sidecar.TlsCustomKeyFilePath("customer.example")
	for _, row := range []struct {
		err    error
		absent bool
	}{
		{err: fmt.Errorf("read %s: %w", path, sidecar.ErrEvsPathAbsent), absent: true},
		{err: fmt.Errorf("read %s: %w", path, sidecar.ErrEvsErased), absent: true},
		{err: fmt.Errorf("read %s: %w", path, sidecar.ErrEvsObjectMissing)},
		{err: fmt.Errorf("read %s: %w", path, context.DeadlineExceeded)},
		{err: errKeyFileSize},
	} {
		answer := keyFileUnread(row.err)
		if !errors.Is(answer, sidecar.ErrTlsCustomKeyUnavailable) || errors.Is(answer, sidecar.ErrTlsCustomKeyFileAbsent) != row.absent || strings.Contains(answer.Error(), path) {
			t.Errorf("%v answers %v", row.err, answer)
		}
	}
}

// A key file kept in this device's queue is not written, or the CA would be asked for a key no other desktop can read.
func TestKeyFileIsWrittenOnceItCommitted(t *testing.T) {
	failed := errors.New("no push")
	for _, row := range []struct {
		result *sidecar.EvsWriteResult
		err    error
		want   error
	}{
		{result: &sidecar.EvsWriteResult{Version: 1}},
		{result: &sidecar.EvsWriteResult{Queued: &sidecar.EvsQueued{QueueId: sidecar.NewId(), Count: 1}}, want: errKeyFileQueued},
		{want: errKeyFileQueued},
		{err: failed, want: failed},
	} {
		if err := keyFileWritten(row.result, row.err); !errors.Is(err, row.want) {
			t.Errorf("%+v, %v answers %v", row.result, row.err, err)
		}
	}
}

// A secret repo whose store's holder is away: a read that would wait for it says so in waited, and a write is queued.
type testKeyFileRepo struct {
	away       bool
	waited     bool
	writeCount int
	data       []byte
}

func (self *testKeyFileRepo) ReadHead(ctx context.Context, args *sidecar.EvsReadArgs, out io.Writer) (*sidecar.EvsFileInfo, error) {
	if self.away {
		self.waited = self.waited || !args.NoWait
		return nil, &sidecar.EvsHolderOfflineError{}
	}
	if self.data == nil {
		return nil, sidecar.ErrEvsPathAbsent
	}
	_, err := out.Write(self.data)
	return &sidecar.EvsFileInfo{}, err
}

func (self *testKeyFileRepo) Write(ctx context.Context, args *sidecar.EvsWriteArgs) (*sidecar.EvsWriteResult, error) {
	self.writeCount += 1
	if self.away {
		return &sidecar.EvsWriteResult{Queued: &sidecar.EvsQueued{QueueId: sidecar.NewId(), Count: self.writeCount}}, nil
	}
	data, err := io.ReadAll(args.Content)
	self.data = data
	return &sidecar.EvsWriteResult{Version: 1}, err
}

// Away from the store's holder a key file's read ends at once, or the ordering pass would stand until the holder came
// back and never reach this desktop's local copy, and a write leaves nothing in the device's queue.
func TestKeyFileWaitsForNoHolder(t *testing.T) {
	ctx := context.Background()
	repo := &testKeyFileRepo{away: true}
	files := &repoFiles{
		repo:     func(repoId sidecar.Id) keyFileRepo { return repo },
		settings: sidecar.DefaultTlsCustomSettings(),
	}
	repoId := sidecar.NewId()
	if _, err := files.ReadKeyFile(ctx, repoId, "customer.example"); !errors.Is(err, sidecar.ErrTlsCustomKeyUnavailable) || errors.Is(err, sidecar.ErrTlsCustomKeyFileAbsent) || repo.waited {
		t.Errorf("a read away from the holder: %v, waiting %t", err, repo.waited)
	}
	if err := files.WriteKeyFile(ctx, repoId, "customer.example", []byte("key")); !errors.Is(err, sidecar.ErrTlsCustomKeyUnavailable) || repo.writeCount != 0 {
		t.Errorf("a write away from the holder: %v, %d queued", err, repo.writeCount)
	}
	repo.away = false
	if err := files.WriteKeyFile(ctx, repoId, "customer.example", []byte("key")); err != nil {
		t.Errorf("a write with the holder back: %v", err)
	}
	if data, err := files.ReadKeyFile(ctx, repoId, "customer.example"); err != nil || string(data) != "key" || repo.writeCount != 1 {
		t.Errorf("the file reads %q, %v after %d writes", data, err, repo.writeCount)
	}
}

// A CA that takes a request and never answers ends it at CaRequestTimeout, as an outcome unknown.
func TestAcmeRequestEndsWhereTheCaNeverAnswers(t *testing.T) {
	ended := make(chan struct{})
	ca := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-ended }))
	defer ca.Close()
	defer close(ended)
	settings := sidecar.DefaultTlsCustomSettings()
	settings.CaRequestTimeout = 20 * time.Millisecond
	client, err := NewClient(ca.URL, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	// far past the client's own tries: a request with no end of its own lasts until then
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	_, err = client.TermsOfService(ctx)
	var problem *sidecar.TlsAcmeProblem
	if err == nil || ctx.Err() != nil || errors.As(err, &problem) {
		t.Errorf("a CA that never answers: %v, the caller's own bound reached %t", err, ctx.Err() != nil)
	}
}
