//go:build !ios_extension && !sidecar_http

// Host-side checks around an isolated installation or scheduled checkout.
// A verified hash authorizes one release command, never an arbitrary command.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"maps"
	"reflect"
	"slices"
	"sync"
)

// One private, serially used workspace. The scheduler or installer closes
// the lease on every exit. Nothing here runs a process on the member device.
type programTemplateGuest struct {
	target    ProgramTemplateCheckout
	guest     ProgramTemplateGuest
	settings  *ProgramSettings
	checks    []ProgramTemplateCheck
	pins      map[string]ProgramSha256
	verified  map[string]ProgramSha256
	recheck   func(context.Context, Id) error
	closeOnce sync.Once
	closeErr  error
	closed    bool
}

// A private runner needs a new view of the guest and its current signed
// grant on both sides of a read and immediately before every effect. Each
// view proves the grant by many looks at the member's vault, and takes the
// store's word once, at the first of them (withRecordSyncOnce).
func (self *programTemplateGuest) current(ctx context.Context, observed Id) error {
	if self == nil || self.closed || self.guest == nil || self.recheck == nil || ctx.Err() != nil {
		return ErrProgramTemplateUnavailable
	}
	ctx, end := withRecordSyncOnce(ctx)
	defer end()
	if err := self.recheck(ctx, observed); err != nil {
		return err
	}
	if err := self.guest.Current(ctx, self.target); err != nil {
		return err
	}
	return ctx.Err()
}

// A close never depends on the permission which may just have been lost.
func (self *programTemplateGuest) Close() error {
	self.closeOnce.Do(func() {
		self.closed = true
		self.closeErr = self.guest.Close()
	})
	return self.closeErr
}

// Authenticate the complete artifact before exposing a reader. This pins
// the bytes across the outer machine reader and a guest's later invocation.
func (self *programTemplateGuest) Tool(ctx context.Context, tool, version string) (io.ReadCloser, ProgramSha256, error) {
	var empty ProgramSha256
	key := tool + "@" + version
	pin := self.pins[key]
	limit := self.settings.TemplateToolMaxByteCount
	index := slices.IndexFunc(self.checks, func(c ProgramTemplateCheck) bool { return c.Tool == tool && c.Version == version })
	if limit <= 0 || pin == empty || index < 0 {
		return nil, empty, ErrProgramTemplateUnavailable
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, empty, err
	}
	stream, expected, err := self.guest.Tool(ctx, tool, version)
	if err != nil || stream == nil {
		if stream != nil {
			_ = stream.Close()
		}
		return nil, empty, templateRefused(err)
	}
	data, readErr := io.ReadAll(io.LimitReader(stream, limit+1))
	closeErr := stream.Close()
	if readErr != nil || closeErr != nil {
		return nil, empty, ErrProgramInvalid
	}
	if len(data) == 0 || int64(len(data)) > limit || expected != pin || sha256.Sum256(data) != pin {
		return nil, empty, templateToolMismatch(self.checks[index])
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, empty, err
	}
	if self.verified == nil {
		self.verified = map[string]ProgramSha256{}
	}
	self.verified[key] = pin
	return io.NopCloser(bytes.NewReader(data)), pin, nil
}

// Require every artifact before even the first check. The enclave must
// independently resolve only a signed release pin in its isolated cache.
func (self *programTemplateGuest) ready() bool {
	if len(self.checks) == 0 {
		return false
	}
	for _, check := range self.checks {
		name := check.Tool + "@" + check.Version
		if self.verified[name] == (ProgramSha256{}) || self.verified[name] != self.pins[name] {
			return false
		}
	}
	return true
}

// No additional flags, environment, checker version or command can be
// supplied through a repository. Both paths turn telemetry off.
func (self *programTemplateGuest) command(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) error {
	if err := self.approved(ctx, check, pin, env); err != nil {
		return err
	}
	return self.current(ctx, Id{})
}

// Whether the command is one of the release's, by its verified tool and in the one environment.
func (self *programTemplateGuest) approved(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) error {
	_, bounded := ctx.Deadline()
	if !bounded || !self.ready() || pin == (ProgramSha256{}) || pin != self.verified[check.Tool+"@"+check.Version] ||
		!slices.ContainsFunc(self.checks, func(allowed ProgramTemplateCheck) bool {
			return reflect.DeepEqual(check, allowed) || allowed.step() && templateStepOf(allowed, check)
		}) {
		return ErrProgramStandingNotCovered
	}
	want := map[string]string{"DO_NOT_TRACK": "1", "CI": "true", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off", "CARGO_NET_OFFLINE": "true", "UV_OFFLINE": "1", "NEXT_TELEMETRY_DISABLED": "1"}
	if self.target.Scope.RunId != (Id{}) {
		want["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
		want["HF_HUB_DISABLE_TELEMETRY"] = "1"
		want["OTEL_SDK_DISABLED"] = "true"
	}
	if !maps.Equal(want, env) {
		return ErrProgramStandingNotCovered
	}
	return nil
}

// An unparseable or oversized check cannot yield a green result.
func (self *programTemplateGuest) output(ctx context.Context, data []byte, exit int, err error) ([]byte, int, error) {
	if err != nil {
		return nil, 0, err
	}
	if len(data) > self.settings.TemplateOutputMaxByteCount {
		return nil, 0, errTemplateReport
	}
	if err := self.current(ctx, Id{}); err != nil {
		return nil, 0, err
	}
	return bytes.Clone(data), exit, nil
}

// Give a lower layer no aliases into the reviewed release or manifest.
func templateGuestCheck(check ProgramTemplateCheck) ProgramTemplateCheck {
	check.Command = slices.Clone(check.Command)
	check.Config = slices.Clone(check.Config)
	check.Setup = cloneTemplateSetup(check.Setup)
	return check
}
