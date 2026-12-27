//go:build !ios_extension && !sidecar_http && !js

// "map it"'s root session (DESIGN-COMPUTE §26.4's Enclaves, §12.8, D-LSTN-9; ENC-1, SCOPE-5): ListenersRootSession over
// SSH's own client, as `ur ssh <enclave> --user root <command>` runs one.
//
//	who      the person alone, whose confirmed act ListenersComponent.Map checked before it asks for a session: the
//	         signed origin is a person's, and the enclave's side takes a root login from no other
//	where    the enclave whose running incarnation is the sidecar the person's list named, by the member's own settings
//	         file: an enclave that restarted since holds other sockets, so it is refused, never followed by its name
//	command  one exec under one unused key, each word quoted, run by the enclave's daemon outside the agents'
//	         container; its authority is checked again each CommandRecheckInterval, and its end closes the session
//	output   kept to ExecStreamMaxByteCount a stream, the enclave's words: never logged
//
// Nothing here files a map: the command asks the enclave's daemon, whose expose waits for the sponsor's approval (I-8).

package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The session of a Sidecar whose device runs SSH's client.
type listenersSshRootSession struct {
	settings *SshSettings
	clock    Clock
	// The reviewed route of root's login to the incarnation the person's list named.
	resolve func(ctx context.Context, incarnationId Id) (sshReviewedRoute, error)
}

var _ ListenersRootSession = (*listenersSshRootSession)(nil)

// This Sidecar's root session: ErrListenersMapUnavailable at each run while its host installs no SSH client.
func newListenersRootSession(core *Sidecar) ListenersRootSession {
	return &listenersSshRootSession{settings: core.settings.Ssh, clock: core.clock, resolve: core.resolveListenersRoot}
}

// The route of root's login to the member's enclave whose newest incarnation is incarnationId.
func (self *Sidecar) resolveListenersRoot(ctx context.Context, incarnationId Id) (sshReviewedRoute, error) {
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, ErrListenersMapUnavailable
	}
	if host := component.current(); host == nil || host.enclaveDial == nil {
		return nil, ErrListenersMapUnavailable
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil {
		return nil, err
	}
	name := ""
	if err := store.walk(ctx, func(file *EnclaveSettingsFile) error {
		if 0 < len(file.Incarnations) {
			last := file.Incarnations[len(file.Incarnations)-1]
			if last != nil && last.SidecarId != nil && *last.SidecarId == incarnationId {
				name = file.Name
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if name == "" {
		return nil, fmt.Errorf("%w: it is no running enclave of yours; refresh it first", ErrListenersMapNoEntry)
	}
	route, err := self.resolveSshCommand(ctx, name, "root")
	if err != nil {
		return nil, err
	}
	if route.target.writer != incarnationId {
		return nil, fmt.Errorf("%w: the enclave restarted; refresh it first", ErrListenersMapNoEntry)
	}
	return route, nil
}

// See ListenersRootSession and the file's comment.
func (self *listenersSshRootSession) RunAsRoot(ctx context.Context, enclaveId Id, argv []string) (*ListenersRootRun, error) {
	settings := self.settings
	if settings == nil || settings.CommandRecheckInterval <= 0 || self.resolve == nil {
		return nil, ErrListenersMapUnavailable
	}
	command, err := listenersShellCommand(argv)
	if err != nil {
		return nil, err
	}
	op := sshOperation{user: "root", operation: "exec", key: make([]byte, sha256.Size)}
	if _, err := rand.Read(op.key); err != nil {
		return nil, err
	}
	op.exec.Command = command
	if _, err := op.scope(settings, HarnessPersonOrigin()); err != nil {
		return nil, err
	}
	route, err := self.resolve(ctx, enclaveId)
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	// a command that waits says nothing, so its authority is read again beside it
	checked := make(chan struct{})
	go func() {
		defer close(checked)
		clock := clockOrReal(self.clock)
		for {
			select {
			case <-life.Done():
				return
			case <-clock.After(settings.CommandRecheckInterval):
				if !route.current(life) {
					cancel()
					return
				}
			}
		}
	}()
	output := &sshExecOutput{limit: settings.ExecStreamMaxByteCount}
	client := &sshCommandClient{
		op: op, settings: settings, origin: HarnessPersonOrigin(), onOutput: output.append,
		current: func() bool { return route.current(life) },
	}
	err = route.invoke(life, client)
	cancel()
	<-checked
	if err != nil {
		return nil, errors.Join(err, ctx.Err())
	}
	return &ListenersRootRun{ExitCode: int(client.exit), Output: output.stdout.String() + output.stderr.String()}, nil
}

// argv as one command of a POSIX shell, which SSH's exec takes: each word that is not plain in single quotes. A word
// with a control character, which no map's command holds, is refused.
func listenersShellCommand(argv []string) (string, error) {
	if len(argv) == 0 {
		return "", errors.New("listeners: no command")
	}
	words := slices.Clone(argv)
	for i, word := range words {
		if strings.ContainsFunc(word, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return "", errors.New("listeners: a command with a control character")
		}
		plain := func(r rune) bool {
			return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || strings.ContainsRune("_@%+=:,./-", r)
		}
		if word == "" || strings.ContainsFunc(word, func(r rune) bool { return !plain(r) }) {
			words[i] = "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
		}
	}
	return strings.Join(words, " "), nil
}
