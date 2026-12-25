// The network's indexer enclave's key, where `ur` launches one through `ur daemon` (DESIGN-COMPUTE §11.7 step 7, "The
// device's source"; DESIGN §7.8, D-TEAM-7). No daemon has an admin path, so `ur` itself makes the key:
//
//	consent  an Owner or Admin allows the one command, its exact bytes, before anything is launched
//	stand    `ur` says to the daemon that it stands by for that enclave
//	run      once the enclave is admitted the daemon names the command; `ur` runs it if it is the one allowed
//	answer   the daemon gets the key alone, and seals it to the enclave
//
// The admin token and its DPoP key never leave this process. A launch nobody stands by for is refused before anyone is
// asked to approve a room.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The two calls of the process that stands by, each a Confirm method of its person's own terminal or app.
const (
	urEnclaveKeyWantedMethod = "enclave.key_wanted"
	urEnclaveKeyMethod       = "enclave.key"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEnclaveKeyMethods)
}

// The enclave the caller stands by for, and with enclave.key its key, empty where none was made.
type urEnclaveKeyParams struct {
	Network   string `json:"network,omitempty"`
	EnclaveId string `json:"enclave_id"`
	Key       string `json:"key,omitempty"`
}

// The admin command the daemon asks for.
type urEnclaveKeyCommand struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   []byte `json:"body"`
}

// A daemon that relays the key. A target without one launches with whatever its own source has.
type urEnclaveKeyTarget interface {
	enclaveKeyRelay(ctx context.Context, call *sidecar.DaemonCall, network string) (*sidecar.EnclaveKeyRelay, error)
}

// The daemon's relay for a caller that is its person: never a harness, nor a process one started.
func (self *urDaemonNetwork) enclaveKeyRelay(ctx context.Context, call *sidecar.DaemonCall, network string) (*sidecar.EnclaveKeyRelay, error) {
	running, err := self.enclaveNetwork(call, network)
	if err != nil {
		return nil, err
	}
	if pid := urCallPid(call); pid <= 0 || running.HarnessAncestor(ctx, pid) {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	if self.enclaveKeys == nil {
		return nil, sidecar.ErrEnclaveIndexerUnavailable
	}
	return self.enclaveKeys, nil
}

// Refuses a launch whose key nobody stands by to make, before the person is asked to approve it. The launcher holds the
// review to its own, so a caller cannot leave the need out.
func urEnclaveAwaitKeyStand(ctx context.Context, target any, call *sidecar.DaemonCall, params *urEnclaveLaunchParams) error {
	host, ok := target.(urEnclaveKeyTarget)
	if !ok || !params.Review.NeedsKey {
		return nil
	}
	relay, err := host.enclaveKeyRelay(ctx, call, params.Network)
	if err != nil {
		return err
	}
	return relay.AwaitStand(ctx, params.Review.EnclaveId)
}

// The two methods, for a daemon that relays.
func urEnclaveKeyMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urEnclaveKeyTarget)
	if !ok {
		return nil
	}
	read := func(ctx context.Context, call *sidecar.DaemonCall) (*sidecar.EnclaveKeyRelay, sidecar.Id, *urEnclaveKeyParams, error) {
		params := &urEnclaveKeyParams{}
		if err := decodeUrParams(call, params); err != nil || !call.Confirmed {
			return nil, sidecar.Id{}, nil, sidecar.ErrHarnessPersonOnly
		}
		enclaveId, err := sidecar.ParseId(params.EnclaveId)
		if err != nil {
			return nil, sidecar.Id{}, nil, sidecar.ErrEnclaveSettingsInvalid
		}
		relay, err := host.enclaveKeyRelay(ctx, call, params.Network)
		return relay, enclaveId, params, err
	}
	return []*sidecar.DaemonMethod{
		{
			// waits as long as the launch it stands by for, and ends with its caller
			Name:    urEnclaveKeyWantedMethod,
			Confirm: true,
			Long:    true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				relay, enclaveId, params, err := read(ctx, call)
				if err != nil {
					return nil, err
				}
				if params.Key != "" {
					return nil, sidecar.ErrEnclaveSettingsInvalid
				}
				command, err := relay.Stand(ctx, enclaveId)
				if err != nil {
					return nil, err
				}
				return &urEnclaveKeyCommand{Method: command.Method, Path: command.Path, Body: command.Body}, nil
			},
		},
		{
			Name:    urEnclaveKeyMethod,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				relay, enclaveId, params, err := read(ctx, call)
				if err != nil {
					return nil, err
				}
				if err := relay.Answer(enclaveId, params.Key); err != nil {
					return nil, err
				}
				return &urEnclaveResolveReply{EnclaveId: enclaveId.String()}, nil
			},
		},
	}
}

// One allowed admin command: run runs it, and erase forgets its token.
type urEnclaveKeyGrant struct {
	run   func(ctx context.Context) ([]byte, error)
	erase func()
}

// Asks an Owner or Admin of network to allow command, in the browser or with device by RFC 8628's device grant, and runs
// nothing yet. Tests replace it.
var urEnclaveKeyConsent = func(ctx context.Context, cli *urCli, command *sidecar.AdminCommand, network *urAdminNetwork, device bool) (*urEnclaveKeyGrant, error) {
	if device {
		env, err := newUrcliDeviceEnv(cli)
		if err != nil {
			return nil, err
		}
		env.network = network
		grant, err := urcliDeviceToken(ctx, env, command)
		if err != nil {
			return nil, err
		}
		return &urEnclaveKeyGrant{
			run:   func(ctx context.Context) ([]byte, error) { return urcliRunCommand(ctx, env.urcliEnv, grant) },
			erase: grant.erase,
		}, nil
	}
	env, err := newUrcliEnv(cli)
	if err != nil {
		return nil, err
	}
	env.network = network
	grant, err := urcliAdminToken(ctx, env, command)
	if err != nil {
		return nil, err
	}
	return &urEnclaveKeyGrant{
		run:   func(ctx context.Context) ([]byte, error) { return urcliRunCommand(ctx, env, grant) },
		erase: grant.erase,
	}, nil
}

// Gets the consent for enclaveId's key, stands by for it while launch runs, and answers what launch does. A key that
// could not be made is the error the person sees, since the launch then only says that none came. The sign-in must be for
// networkId, the reviewed launch's: another's key would enroll the enclave there.
func urEnclaveLaunchWithKey(ctx context.Context, cli *urCli, options docopt.Opts, network string, networkId sidecar.Id, enclaveId sidecar.Id, launch func(ctx context.Context) error) error {
	command, err := sidecar.EnclaveIndexerKeyCommand(enclaveId, nil)
	if err != nil {
		return err
	}
	cli.printf("The indexer's key takes an Owner's or Admin's sign-in, for that one command.\n")
	grant, err := urEnclaveKeyConsent(ctx, cli, command, &urAdminNetwork{networkId: networkId, name: network}, urOptionBool(options, "--device"))
	if err != nil {
		return err
	}
	defer grant.erase()
	standCtx, cancel := context.WithCancel(ctx)
	answered := make(chan error, 1)
	go func() {
		answered <- urEnclaveAnswerKey(standCtx, cli, network, enclaveId, command, grant)
	}()
	launchErr := launch(ctx)
	cancel()
	keyErr := <-answered
	if launchErr != nil && keyErr != nil && !errors.Is(keyErr, context.Canceled) {
		return errors.Join(keyErr, launchErr)
	}
	return launchErr
}

// Stands by until the daemon names the command, runs it if it is command to the byte, and answers the key. A key not
// made is answered too, so the launch need not wait for it.
func urEnclaveAnswerKey(ctx context.Context, cli *urCli, network string, enclaveId sidecar.Id, command *sidecar.AdminCommand, grant *urEnclaveKeyGrant) error {
	params := &urEnclaveKeyParams{Network: network, EnclaveId: enclaveId.String()}
	wanted := &urEnclaveKeyCommand{}
	if err := cli.awaitDaemon(ctx, urEnclaveKeyWantedMethod, params, true, wanted); err != nil {
		if ctx.Err() != nil {
			// the launch ended first, and the call's own error says only that its session did
			return ctx.Err()
		}
		return err
	}
	key, keyErr := func() (string, error) {
		if wanted.Method != command.Method || wanted.Path != command.Path || !bytes.Equal(wanted.Body, command.Body) {
			return "", errors.New("the daemon asked for another command than the one allowed, and it was not run")
		}
		body, err := grant.run(ctx)
		if err != nil {
			return "", err
		}
		defer clear(body)
		answer := &struct {
			AuthKey string `json:"auth_key"`
			Error   *struct {
				Message string `json:"message"`
			} `json:"error"`
		}{}
		if err := json.Unmarshal(body, answer); err != nil {
			return "", errors.New("the answer to the indexer's key command does not parse")
		}
		if answer.Error != nil {
			return "", &urAdminRefusal{message: sidecar.HarnessSanitizeLine(answer.Error.Message)}
		}
		if answer.AuthKey == "" {
			return "", errors.New("the answer to the indexer's key command holds no key")
		}
		return answer.AuthKey, nil
	}()
	params.Key = key
	if err := cli.callDaemon(ctx, urEnclaveKeyMethod, params, true, &urEnclaveResolveReply{}); keyErr == nil {
		return err
	}
	return keyErr
}
