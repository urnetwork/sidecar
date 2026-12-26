//go:build !sidecar_http && !js && !ios && !ios_extension && !android && !sdk_mobile_bind && !windows

package sidecar

// The waits for a repo's first key keep their own bounds while the log entry that the key was made at does not come
// (gkm_pin_wait.go): a mount or a call on a repo given a moment ago, a person's mail act, and a repo's creation.

import (
	"context"
	"errors"
	"testing"
	"time"
)

// What a key client answers of a delivery made past what this device has read, once the wait for that entry ended: with
// ctx, at end, or at once where the call may not wait.
func testKeyEntryBehind(ctx context.Context, end <-chan struct{}) error {
	if ctx.Value(gkmPinWaitOffKey{}) == nil {
		select {
		case <-ctx.Done():
		case <-end:
		}
	}
	return &GkmLogBehindError{Needs: 9, Read: 7, Cause: ErrConfigClientWithheld, ahead: gkmPinAhead(9, "generation 1"), ended: ctx.Err()}
}

// A device whose only delivery of the repo is made past what it has read.
type testFirstKeyBehindGkm struct {
	*evsTestFirstKeyGkm
	end <-chan struct{}
}

// The log's lag, as long as the call may wait for it.
func (self *testFirstKeyBehindGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return nil, testKeyEntryBehind(ctx, self.end)
}

// A mount, a call and a creation end at their own bounds, each of which had grown by the wait's whole minute a look.
func TestFirstKeyWaitsKeepTheirBoundWhileTheLogIsBehind(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	config := publisher.writer.world.config
	func() {
		config.stateLock.Lock()
		defer config.stateLock.Unlock()
		config.readers = append(config.readers, evsTestId("a phone behind"))
	}()
	device := newEvsTestDevice(t, publisher, "a phone behind")
	client := device.test.client
	end := make(chan struct{})
	client.args.Gkm = &testFirstKeyBehindGkm{evsTestFirstKeyGkm: newEvsTestFirstKeyGkm(), end: end}
	client.clock = clockOrReal(nil)
	repoId := device.engine.mount.RepoId
	for name, wait := range map[string]func() error{
		"a mount": func() error {
			waits, err := client.awaitFirstKey(t.Context(), repoId, client.clock, 20*time.Millisecond)
			if err == nil && !waits {
				return errors.New("it says that nothing is waited for")
			}
			return err
		},
		"a creation": func() error {
			err := client.awaitFirstGeneration(t.Context(), repoId, time.Millisecond, 2)
			if errors.Is(err, ErrEvsRepoKeying) && errors.Is(err, ErrGkmAuthAhead) {
				return nil
			}
			return errors.Join(errors.New("it answers"), err)
		},
	} {
		ended := make(chan error, 1)
		go func() { ended <- wait() }()
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(testScaled(10 * time.Second)):
			t.Errorf("%s waits past its bound for a log entry that does not come", name)
		}
	}
	close(end)
}

// The mail keys of a device whose only deliveries are made past what it has read.
type testMailSeatBehindGkm struct {
	*mailSeatTestKeys
	end <-chan struct{}
}

// The log's lag, as long as the call may wait for it.
func (self *testMailSeatBehindGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return nil, testKeyEntryBehind(ctx, self.end)
}

// A person's mail act answers within MailSettings.SeatTimeout, in all, that mail is still being set up.
func TestMailSeatKeepsItsBoundWhileTheLogIsBehind(t *testing.T) {
	world := newMailSeatTestWorld(t)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	end := make(chan struct{})
	bound := *binding
	bound.Gkm = &testMailSeatBehindGkm{mailSeatTestKeys: world.keys, end: end}
	world.client.Bind(&bound)
	world.client.settings.SeatTimeout = 20 * time.Millisecond
	world.client.clock = clockOrReal(nil)
	ended := make(chan error, 1)
	go func() { ended <- world.client.awaitSeat(t.Context(), mailSeatMailbox) }()
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(testScaled(10 * time.Second)):
		t.Error("the act waits past its bound for a log entry that does not come")
	}
	close(end)
}
