//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Burner in the person's web browser on ur daemon (mail_browser.go has the rules, mail_browser_wire.go the wire).
//
//	the browser's   mail.browser.*, which the browser's native host relays (cli/cmd_native_host.go). No network is named: the
//	                pairing finds it. A caller is a control session of no agent and no container, whose process has no
//	                harness among those that started it and a browser that the daemon can name. None is confirmed, since
//	                nobody pressed anything in an app of ours: what stands in for it is the unlock that each secret takes
//	the person's    mail.browsers and its acts, from their own app or ur alone, as every other act on their logins is
//
// The desk is one for the daemon, so a browser that asks is seen by every session that lists them.

package sidecar

import (
	"context"
	"errors"
)

// The browser among the starters of the call's process, and false for a caller that no browser of the person's started.
func (self *Daemon) mailBrowserCaller(ctx context.Context, call *DaemonCall) (*MailBrowserCaller, bool) {
	if call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.Agent != "" || call.Agent != nil ||
		call.Hello.fromContainer || call.linked || call.Hello.PeerPid <= 0 || call.SessionDone == nil {
		return nil, false
	}
	if self.HarnessAncestor(ctx, int(call.Hello.PeerPid)) {
		return nil, false
	}
	ancestors, err := toldProcessAncestors(ctx, self.processes(), int(call.Hello.PeerPid), daemonBrowserAncestorDepthCount)
	if err != nil {
		return nil, false
	}
	program := MailBrowserProgramOf(ancestors)
	return &MailBrowserCaller{Program: program, Done: call.SessionDone}, program != ""
}

// How far up a native host's browser is looked for.
const daemonBrowserAncestorDepthCount = 64

// The daemon's one desk for browsers.
func (self *Daemon) mailBrowsers() *MailBrowserDesk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.mailBrowserDesk == nil {
		self.mailBrowserDesk = NewMailBrowserDesk(&MailBrowserDeskArgs{
			Networks: func() []*MailBrowserNetwork {
				networks := []*MailBrowserNetwork{}
				for _, hosted := range self.Sidecars() {
					if network := MailBrowserNetworkOf(hosted.Sidecar); network != nil {
						networks = append(networks, network)
					}
				}
				return networks
			},
			Ask:   self.askPerson,
			Clock: self.clock,
			Log:   self.log,
		})
	}
	return self.mailBrowserDesk
}

// The methods of this daemon.
func (self *Daemon) MailBrowserMethods() []*DaemonMethod {
	methods := []*DaemonMethod{}
	for _, name := range MailBrowserMethods() {
		methods = append(methods, &DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			caller, ok := self.mailBrowserCaller(ctx, call)
			if !ok {
				return nil, ErrMailSecretPersonOnly
			}
			request := &MailBrowserRequest{}
			if err := decodeDaemonSocketParams(call, request); err != nil {
				return nil, ErrMailSecretInvalid
			}
			return self.mailBrowsers().Serve(ctx, name, request, caller)
		}})
	}
	own := func(name string, act func(ctx context.Context, call *DaemonCall, id string) error) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if !daemonCallFromApp(call) {
				return nil, ErrMailSecretPersonOnly
			}
			if programDaemonUnderHarness(self)(ctx, call) {
				if lost := programDaemonLostNetwork(self)(ctx, call); lost != nil {
					return &DaemonMailBrowsersReply{Browsers: []*DaemonMailBrowser{}, Waiting: []*DaemonMailBrowser{}, Refused: PersonUnlockKeysLost, LostNetworkId: lost}, nil
				}
				return nil, ErrMailSecretPersonOnly
			}
			params := &DaemonMailBrowsersParams{}
			if err := decodeDaemonSocketParams(call, params); err != nil {
				return nil, ErrMailSecretInvalid
			}
			if _, err := memberReviewScopeOf(ctx, call, &params.MemberReviewScope); err != nil {
				return nil, err
			}
			refused := PersonUnlockReason("")
			if act != nil {
				if params.Id == "" {
					return nil, ErrMailSecretInvalid
				}
				var refusal *PersonUnlockRefusal
				if err := act(ctx, call, params.Id); errors.As(err, &refusal) {
					refused = refusal.Reason
				} else if err != nil {
					return nil, err
				}
			}
			reply, err := self.mailBrowsers().Browsers(call.NetworkId)
			if err != nil {
				return nil, err
			}
			reply.Refused = refused
			return reply, nil
		}}
	}
	return append(methods,
		own(DaemonMethodMailBrowsers, nil),
		own(DaemonMethodMailBrowsersAllow, func(ctx context.Context, call *DaemonCall, id string) error {
			return self.mailBrowsers().Allow(ctx, call.NetworkId, id, call.SessionDone)
		}),
		own(DaemonMethodMailBrowsersRefuse, func(ctx context.Context, call *DaemonCall, id string) error {
			self.mailBrowsers().Refuse(id)
			return nil
		}),
		own(DaemonMethodMailBrowsersRemove, func(ctx context.Context, call *DaemonCall, id string) error {
			return self.mailBrowsers().Remove(call.NetworkId, id)
		}),
	)
}

// Where the daemon reads processes.
func (self *Daemon) processes() ProcessTable {
	if self.settings.Processes != nil {
		return self.settings.Processes
	}
	return SystemProcessTable()
}
