//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's git host methods (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): a person's outside git hosts, SSH keys,
// allowed repositories and git name, for ur git-host and the desktop apps, each on its call's network through its
// Sidecar's GitHostSetup (git_host_view.go). An app on a phone holds the core and calls that itself.
//
//	git_hosts.show              everything the person set up, with what each key and host is used for. No private key
//	git_hosts.name.set          the name and address on their commits
//	git_hosts.key.save          makes a key, or takes one of theirs, for all their devices. The private half and the
//	                            passphrase come in the call alone and are cleared after it
//	git_hosts.key.rm            removes a key from all their devices
//	git_hosts.host.check        the key a host shows now beside the one known for it. It dials the host and changes
//	                            nothing. With own_connection it is confirmed, since the host then sees this device
//	git_hosts.host.confirm      pins the key the person compared, and with own_connection allows this device's own
//	                            connection to that host
//	git_hosts.host.rm           forgets a host
//	git_hosts.repository.allow  puts a repository on the list, or gives it another key
//	git_hosts.repository.rm     takes it off
//
// All but show and check are Confirm methods, a person's act from control. ur daemon refuses all but show to a caller
// with a harness process among its ancestors (cli/cmd_git_host_methods.go): what an agent may reach is never an agent's
// to say. ur native-host relays none. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// The params of a git host method that don't read.
var errDaemonGitHostsParams = errors.New("git hosts: the params do not read")

// The daemon's git host methods, unguarded: ur daemon's guard refuses them under a harness before they run.
func DaemonGitHostMethods() []*DaemonMethod {
	// what act does with the call's setup, its refusal in the reply
	method := func(name string, confirm bool, params func() any, act func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) error) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			read := params()
			if saved, ok := read.(*DaemonGitHostsKeySaveParams); ok {
				defer func() { clear(saved.Private); clear(saved.Passphrase) }()
				// the same two as sent, also where they don't decode
				defer clear(call.Params)
			}
			if err := decodeDaemonSocketParams(call, read); err != nil {
				return nil, fmt.Errorf("%w: %w", errDaemonGitHostsParams, err)
			}
			if call.Sidecar == nil {
				return nil, fmt.Errorf("%w: no network's sidecar", errDaemonGitHostsParams)
			}
			reply := &DaemonGitHostsReply{}
			setup, err := call.Sidecar.GitHostSetup()
			if err == nil {
				err = act(ctx, call, setup, read, reply)
			}
			if err != nil {
				if refusal := GitHostRefusalOf(err); refusal != nil {
					return &DaemonGitHostsReply{Refusal: refusal}, nil
				}
				return nil, err
			}
			if confirm {
				// what was done is done, whether or not the view reads after it
				if view, err := setup.View(ctx); err == nil {
					reply.View = view
				}
			}
			return reply, nil
		}}
	}
	hostParams := func() any { return &DaemonGitHostsHostParams{} }
	repositoryParams := func() any { return &DaemonGitHostsRepositoryParams{} }
	return []*DaemonMethod{
		method(DaemonMethodGitHostsShow, false, func() any { return &DaemonGitHostsParams{} },
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) (err error) {
				reply.View, err = setup.View(ctx)
				return err
			}),
		method(DaemonMethodGitHostsNameSet, true, func() any { return &DaemonGitHostsNameParams{} },
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) error {
				named := params.(*DaemonGitHostsNameParams)
				return setup.SetPerson(ctx, call.Confirmed, &GitPerson{Name: strings.TrimSpace(named.Name), Email: strings.TrimSpace(named.Email)})
			}),
		method(DaemonMethodGitHostsKeySave, true, func() any { return &DaemonGitHostsKeySaveParams{} },
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) error {
				saved := params.(*DaemonGitHostsKeySaveParams)
				args := &GitHostKeySaveArgs{Confirmed: call.Confirmed, Name: strings.TrimSpace(saved.Name), Private: saved.Private, Passphrase: saved.Passphrase}
				if saved.Replaces != nil {
					args.KeyId = *saved.Replaces
				}
				entry, err := setup.SaveKey(ctx, args)
				if err != nil {
					return err
				}
				reply.Key, err = setup.keyView(entry)
				return err
			}),
		method(DaemonMethodGitHostsKeyRemove, true, func() any { return &DaemonGitHostsKeyRemoveParams{} },
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) error {
				return setup.RemoveKey(ctx, call.Confirmed, params.(*DaemonGitHostsKeyRemoveParams).KeyId)
			}),
		method(DaemonMethodGitHostsHostCheck, false, hostParams,
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) (err error) {
				host := params.(*DaemonGitHostsHostParams)
				reply.Check, err = setup.CheckHost(ctx, call.Confirmed, host.Host, host.OwnConnection)
				return err
			}),
		method(DaemonMethodGitHostsHostConfirm, true, hostParams,
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) error {
				host := params.(*DaemonGitHostsHostParams)
				if host.Pin == nil {
					return fmt.Errorf("%w: no key", errDaemonGitHostsParams)
				}
				return setup.ConfirmNamedHost(ctx, call.Confirmed, host.Host, *host.Pin, host.OwnConnection)
			}),
		method(DaemonMethodGitHostsHostRemove, true, hostParams,
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) error {
				return setup.RemoveNamedHost(ctx, call.Confirmed, params.(*DaemonGitHostsHostParams).Host)
			}),
		method(DaemonMethodGitHostsRepositoryAllow, true, repositoryParams,
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) error {
				repository := params.(*DaemonGitHostsRepositoryParams)
				keyId := Id{}
				if repository.KeyId != nil {
					keyId = *repository.KeyId
				}
				return setup.AllowAddress(ctx, call.Confirmed, repository.Address, keyId, repository.CloudComputers)
			}),
		method(DaemonMethodGitHostsRepositoryRemove, true, repositoryParams,
			func(ctx context.Context, call *DaemonCall, setup *GitHostSetup, params any, reply *DaemonGitHostsReply) error {
				return setup.RemoveRepository(ctx, call.Confirmed, params.(*DaemonGitHostsRepositoryParams).Repository)
			}),
	}
}
