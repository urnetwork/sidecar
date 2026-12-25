//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's connection methods (DESIGN-COMPUTE §15.1, §15.3, §25.5, §25.6, §25.7; D-CORE-13; CONN-M13-10): what `ur
// connect`, `ur connections`, `ur disconnect` and a remote-mode app's Connections() call, on desktop legs only, each on
// its call's network (§5.8's network rule) through its Sidecar, beside the other control methods:
//
//	connections.ls               the member's connections as ConnectionViews, read as ConnectionStatuses reads (the
//	                             verified owner, its admission and the member's consent around the read): never a token,
//	                             an exit, a subject or a client
//	connections.services         the services this device may connect, with their features in words
//	                             (ConnectionServices), which ur connect shows before it asks
//	connections.services.disclosures
//	                             the same services, each with its signed disclosure in the language asked
//	                             (ConnectionServicesWithDisclosures), which an app shows before it connects one; browsing
//	                             acknowledges nothing
//	connections.show             one connection by its label; not_found where none of the member's stands
//	connections.disconnect.plan  what disconnecting a connection by its label does (ConnectionDisconnect.Plan): first the
//	                             calendar links that name it, then how each of its tokens ends and the provider's pages
//	connections.disconnect       a Confirm method: the plan the person confirmed, carried out by the repo id and the
//	                             links it named (ConnectionDisconnect.Disconnect); not_revoked, with each token's outcome,
//	                             where one could not be ended and the person did not go on anyway
//	connections.leave.plan       what the person's own Leave does (ConnectionLeave.Plan, §25.7's Leave and removal row): each
//	                             connection as its disconnect would go, each plan's login, and the calendar links whose app
//	                             passwords the person revokes at their providers
//	connections.leave            a Confirm method: the plan the person confirmed, carried out over the connections, the
//	                             logins and the links it listed (ConnectionLeave.Leave); not_revoked or no_copy, with what
//	                             came of each, where a login was not ended. It ends no membership
//	connections.connect.check    a person's own definition found from its issuer's metadata (ServiceDefinitionDiscover)
//	                             through the egress, writing nothing: the issuer, hosts and scopes ur shows before the
//	                             flow (§15.1's --issuer row); refused off a desktop and where the network lets its
//	                             members add no service of their own, before anything leaves
//	connections.connect          a Confirm method: one sign-in (Connector.Begin) for a new connection, a feature added or
//	                             a connection made usable on this device; its page sent to the caller as the
//	                             notification connections.connect.browser, which ur opens in the system browser outside
//	                             the egress (Q-CONN-10), then the loopback's one redirect awaited as the person's time,
//	                             outside the request's bound (daemonPersonWait), and the connection it made answered.
//	                             The sign-in ends with the caller's session
//	connections.egress           a Confirm method that sets a connection's route, auto or direct (Q-CONN-16), the
//	                             person's confirmed act (Sidecar.SetConnectionEgress); refused where the network's policy
//	                             sets every connection's route
//	connections.answer           a Confirm method: the person's answer to the connection_request card of an agent
//	                             (ServiceComponent.AnswerConnectionRequest)
//	connections.replace.ls       the member's connections a revoked device could read, as this device offers to replace
//	                             them (ConnectionReplace.Offers, §25.7's A lost device)
//	connections.replace          a Confirm method: a connection by its label replaced (ConnectionReplace.Begin): its tokens
//	                             ended at the provider first, then a sign-in as the same account, its page sent and its
//	                             redirect awaited as connections.connect's are, with the pages where the person removes the
//	                             app first at a provider that ends no single token
//	connections.replace.dismiss  a Confirm method: the person's answer that a connection need not be replaced, which ends its
//	                             offers on this device (ConnectionReplace.Dismiss)
//
// ur daemon registers them (cli/cmd_connections_methods.go), with connections.connect.check and every Confirm method
// refused to a caller with a harness process among its ancestors, so an agent's shell can neither connect, disconnect,
// replace nor reroute a service; ur native-host relays none. Every act's origin is
// the call's: a person's confirmed control call alone connects or disconnects (§25.5's Who), whatever the method says. A
// refusal is the reply {"refusal": {...}} (NewDaemonConnectionRefusalReply), naming no token, code or secret. Safe for
// concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

var (
	// The params of a connection method that do not read.
	errDaemonConnectionParams = errors.New("connections: the params do not read")
	// A sign-in this device's daemon cannot carry: the redirect is an app's browser's to capture.
	errDaemonConnectionNoLoopback = fmt.Errorf("%w: this device signs in through its app, not ur", ErrConnectRefused)
	// The caller that would open the sign-in's page has no session to be told on.
	errDaemonConnectionNoBrowser = fmt.Errorf("%w: no caller to open the sign-in's page", ErrConnectRefused)
	// The caller left before the sign-in's redirect came back.
	errDaemonConnectionCallerLeft = fmt.Errorf("%w: the caller left before the sign-in came back", ErrConnectDeclined)
)

// The daemon's connection methods (see the file header), the acts unguarded: cli's guard refuses them under a harness
// before they run.
func DaemonConnectionMethods() []*DaemonMethod {
	answer := func(result any, err error) (any, error) {
		if err == nil {
			return result, nil
		}
		if reply := NewDaemonConnectionRefusalReply(err); reply != nil {
			if disconnected, ok := result.(*ConnectionDisconnected); ok && disconnected != nil {
				reply.Disconnected = disconnected
			}
			if left, ok := result.(*ConnectionLeaving); ok && left != nil {
				reply.Left = left
			}
			return reply, nil
		}
		return nil, err
	}
	sidecarOf := func(call *DaemonCall, params any) (*Sidecar, error) {
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return nil, fmt.Errorf("%w: %w", errDaemonConnectionParams, err)
		}
		if call.Sidecar == nil {
			return nil, fmt.Errorf("%w: no network's sidecar", errDaemonConnectionParams)
		}
		return call.Sidecar, nil
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodConnectionsLs,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				sidecar, err := sidecarOf(call, &DaemonConnectionsParams{})
				if err != nil {
					return nil, err
				}
				return answer(SettledConnectionRead(ctx, sidecar, sidecar.ConnectionViews))
			},
		},
		{
			Name:    DaemonMethodConnectionsServices,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				sidecar, err := sidecarOf(call, &DaemonConnectionsParams{})
				if err != nil {
					return nil, err
				}
				return answer(SettledConnectionRead(ctx, sidecar, sidecar.ConnectionServices))
			},
		},
		{
			Name:    DaemonMethodConnectionsDisclosures,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionDisclosuresParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(SettledConnectionRead(ctx, sidecar, func(ctx context.Context) ([]*ConnectionServiceWithDisclosure, error) {
					return sidecar.ConnectionServicesWithDisclosures(ctx, params.Locale)
				}))
			},
		},
		{
			Name:    DaemonMethodConnectionsShow,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionLabelParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(daemonConnectionView(ctx, sidecar, params.Label))
			},
		},
		{
			Name:    DaemonMethodConnectionsDisconnectPlan,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionLabelParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(daemonConnectionDisconnectPlan(ctx, sidecar, params.Label))
			},
		},
		{
			Name:    DaemonMethodConnectionsDisconnect,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionDisconnectParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(daemonConnectionDisconnect(ctx, call, sidecar, params))
			},
		},
		{
			Name:    DaemonMethodConnectionsLeavePlan,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				sidecar, err := sidecarOf(call, &DaemonConnectionsParams{})
				if err != nil {
					return nil, err
				}
				leave, err := sidecar.ConnectionLeave()
				if err != nil {
					return answer(nil, err)
				}
				return answer(SettledConnectionRead(ctx, sidecar, leave.Plan))
			},
		},
		{
			Name:    DaemonMethodConnectionsLeave,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionLeaveParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(daemonConnectionLeave(ctx, call, sidecar, params))
			},
		},
		{
			Name:    DaemonMethodConnectionsConnectCheck,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionConnectParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				// discovery needs no secret, and none is kept
				params.ClientSecret = ""
				return answer(daemonConnectionConnectCheck(ctx, sidecar, params))
			},
		},
		{
			Name:    DaemonMethodConnectionsConnect,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionConnectParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				secret := []byte(params.ClientSecret)
				params.ClientSecret = ""
				defer clear(secret)
				return answer(daemonConnectionConnect(ctx, call, sidecar, params, secret))
			},
		},
		{
			Name:    DaemonMethodConnectionsEgress,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionEgressParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(sidecar.SetConnectionEgress(ctx, daemonConnectionOrigin(call), params.Label, params.Egress))
			},
		},
		{
			Name:    DaemonMethodConnectionsAnswer,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionAnswerParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				component, err := sidecar.ServiceComponent()
				if err != nil {
					return answer(nil, err)
				}
				return answer(&DaemonConnectionAnswered{RequestId: params.RequestId},
					component.AnswerConnectionRequest(ctx, daemonConnectionOrigin(call), params.RequestId, &params.Answer))
			},
		},
		{
			Name:    DaemonMethodConnectionsReplaceLs,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				sidecar, err := sidecarOf(call, &DaemonConnectionsParams{})
				if err != nil {
					return nil, err
				}
				replace, err := sidecar.ConnectionReplace()
				if err != nil {
					return answer(nil, err)
				}
				return answer(SettledConnectionRead(ctx, sidecar, replace.Offers))
			},
		},
		{
			Name:    DaemonMethodConnectionsReplace,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionLabelParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(daemonConnectionReplace(ctx, call, sidecar, params.Label))
			},
		},
		{
			Name:    DaemonMethodConnectionsReplaceDismiss,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonConnectionLabelParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(daemonConnectionReplaceDismiss(ctx, call, sidecar, params.Label))
			},
		},
	}
}

// Who an act's call files as: a person's confirmed control call, else an unconfirmed one, which connects and
// disconnects nothing (§25.5's Who).
func daemonConnectionOrigin(call *DaemonCall) SidecarActOrigin {
	switch {
	case call.Hello != nil && call.Hello.Mode == DaemonModeMcp:
		return SidecarActMcp
	case call.Hello != nil && call.Hello.Mode == DaemonModeHook:
		return SidecarActHook
	case call.Confirmed:
		return SidecarActConfirmed
	}
	return SidecarActUnconfirmed
}

// The member's connection labeled label.
func daemonConnectionView(ctx context.Context, sidecar *Sidecar, label string) (*ConnectionView, error) {
	return SettledConnectionRead(ctx, sidecar, func(ctx context.Context) (*ConnectionView, error) {
		return sidecar.ConnectionViewByLabel(ctx, label)
	})
}

// The plan for the member's connection labeled label, its repo found by the consenting member's read.
func daemonConnectionDisconnectPlan(ctx context.Context, sidecar *Sidecar, label string) (*ConnectionDisconnectPlan, error) {
	view, err := daemonConnectionView(ctx, sidecar, label)
	if err != nil {
		return nil, err
	}
	disconnect, err := sidecar.ConnectionDisconnect()
	if err != nil {
		return nil, err
	}
	return disconnect.Plan(ctx, view.RepoId)
}

// The person's disconnect of the plan they confirmed: refused but for their confirmed act, and where a link that names
// the connection was not among those the plan showed.
func daemonConnectionDisconnect(ctx context.Context, call *DaemonCall, sidecar *Sidecar, params *DaemonConnectionDisconnectParams) (*ConnectionDisconnected, error) {
	if params.RepoId == (Id{}) {
		return nil, fmt.Errorf("%w: no connection named", errDaemonConnectionParams)
	}
	disconnect, err := sidecar.ConnectionDisconnect()
	if err != nil {
		return nil, err
	}
	return disconnect.Disconnect(ctx, &ConnectionDisconnectRunArgs{
		Origin:      daemonConnectionOrigin(call),
		RepoId:      params.RepoId,
		LinkRepoIds: slices.Clone(params.LinkRepoIds),
		Anyway:      params.Anyway,
	})
}

// The person's own Leave of the plan they confirmed: refused but for their confirmed act, where the confirmation lists
// nothing it was shown, and where a connection, a login or a link stands that it did not show.
func daemonConnectionLeave(ctx context.Context, call *DaemonCall, sidecar *Sidecar, params *DaemonConnectionLeaveParams) (*ConnectionLeaving, error) {
	if params.RepoIds == nil {
		return nil, fmt.Errorf("%w: no confirmation of what would end", errDaemonConnectionParams)
	}
	leave, err := sidecar.ConnectionLeave()
	if err != nil {
		return nil, err
	}
	return leave.Leave(ctx, &ConnectionLeaveArgs{
		Origin:      daemonConnectionOrigin(call),
		RepoIds:     slices.Clone(params.RepoIds),
		LinkRepoIds: slices.Clone(params.LinkRepoIds),
		Anyway:      params.Anyway,
	})
}

// A person's own definition from its issuer's metadata, fetched through an egress session that lists the issuer's host
// alone: refused before anything leaves off a desktop, on a device that is not the member's approval-capable one, and
// where the network lets its members add no service of their own.
func daemonConnectionOwnDefinition(ctx context.Context, sidecar *Sidecar, params *DaemonConnectionConnectParams) (*ServiceDefinition, error) {
	connector, err := sidecar.Connector()
	if err != nil {
		return nil, err
	}
	store, err := connector.store()
	if err != nil {
		return nil, err
	}
	capable, err := connector.approvalCapable()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConnectRefused, err)
	}
	if !capable {
		return nil, ErrConnectRefused
	}
	me, _, err := store.member(true)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConnectRefused, err)
	}
	if me.Platform != DeviceSealPlatformDesktop {
		// a person's own definitions are made on desktops (CO-41's answer to Q-CONN-2)
		return nil, fmt.Errorf("%w: a person's own definition off a desktop", ErrConnectionService)
	}
	connect, err := connector.connectPolicy()
	if err != nil {
		return nil, err
	}
	if !connect.Custom {
		return nil, serviceRefusal(ServiceCodeRefused, nil, "the network does not let its members add their own services")
	}
	issuer, err := url.Parse(params.Issuer)
	if err != nil || issuer.Scheme != connectHttpsScheme || issuer.Hostname() == "" {
		return nil, fmt.Errorf("%w: an issuer that is not an https URL", ErrConnectionInvalid)
	}
	egress, err := connector.egress()
	if err != nil {
		return nil, err
	}
	session, err := egress.Session(&ServiceEgressSessionArgs{
		Policy: &connect.ComputeRoutePolicy,
		Route:  &ServiceRoute{Egress: AclComputeEgressAuto},
		Hosts:  []*ServiceEgressHost{{Name: strings.ToLower(issuer.Hostname()), Port: serviceEgressHttpsPort}},
	})
	if err != nil {
		return nil, err
	}
	defer session.Close()
	return ServiceDefinitionDiscover(ctx, &ServiceDefinitionDiscoverArgs{
		Issuer:   params.Issuer,
		ClientId: params.ClientId,
		ApiHosts: slices.Clone(params.ApiHosts),
		Scopes:   slices.Clone(params.Scopes),
		Fetch:    ServiceDiscoveryFetch(session, Version, connector.settings),
		Settings: connector.settings,
	})
}

// What a person's own definition would connect to, for ur to show before the flow.
func daemonConnectionConnectCheck(ctx context.Context, sidecar *Sidecar, params *DaemonConnectionConnectParams) (*DaemonConnectionConnectCheck, error) {
	if params.Purpose != "" && params.Purpose != ConnectPurposeNew || params.Issuer == "" {
		return nil, fmt.Errorf("%w: a check is of a person's own definition by its issuer", errDaemonConnectionParams)
	}
	definition, err := daemonConnectionOwnDefinition(ctx, sidecar, params)
	if err != nil {
		return nil, err
	}
	check := &DaemonConnectionConnectCheck{
		Name:       definition.Name,
		Hosts:      slices.Clone(definition.Hosts),
		ApiHosts:   []string{},
		Scopes:     []string{},
		Revocation: definition.Revocation != nil && definition.Revocation.Kind != ServiceRevocationNone,
	}
	if definition.Issuer != nil {
		check.Issuer = definition.Issuer.Url
	}
	if definition.ApiHosts != nil {
		check.ApiHosts = slices.Clone(definition.ApiHosts.Hosts)
	}
	scopes, err := definition.Scopes(daemonConnectionFeatureNames(definition))
	if err != nil {
		return nil, err
	}
	check.Scopes = scopes
	return check, nil
}

// One sign-in the person confirmed, begun and run to its end (see the file header).
func daemonConnectionConnect(ctx context.Context, call *DaemonCall, sidecar *Sidecar, params *DaemonConnectionConnectParams, secret []byte) (*DaemonConnectionConnected, error) {
	origin := daemonConnectionOrigin(call)
	if origin != SidecarActConfirmed {
		// before anything is read or sent (§25.5's Who)
		return nil, ErrConnectRefused
	}
	if call.Notify == nil {
		return nil, errDaemonConnectionNoBrowser
	}
	connector, err := sidecar.Connector()
	if err != nil {
		return nil, err
	}
	purpose := params.Purpose
	if purpose == "" {
		purpose = ConnectPurposeNew
	}
	args := &ConnectArgs{Origin: origin, Purpose: purpose, Features: slices.Clone(params.Features)}
	switch purpose {
	case ConnectPurposeNew:
		args.Label, args.Egress = params.Label, params.Egress
		if params.Issuer == "" {
			args.ServiceId = params.Service
			if len(args.Features) == 0 {
				// none chosen is every feature of the service, which ur showed before the person confirmed
				store, err := connector.store()
				if err != nil {
					return nil, err
				}
				definition, _, err := store.policyDefinition(params.Service)
				if err != nil {
					return nil, err
				}
				args.Features = daemonConnectionFeatureNames(definition)
			}
			break
		}
		if params.Service != "" {
			return nil, fmt.Errorf("%w: a service by id or a person's own definition, one of them", ErrConnectionInvalid)
		}
		definition, err := daemonConnectionOwnDefinition(ctx, sidecar, params)
		if err != nil {
			return nil, err
		}
		args.OwnDefinition, args.OwnClientSecret = definition, secret
		args.Features = daemonConnectionFeatureNames(definition)
	case ConnectPurposeAddFeature, ConnectPurposeUseHere:
		view, err := daemonConnectionView(ctx, sidecar, params.Label)
		if err != nil {
			return nil, err
		}
		args.RepoId = view.RepoId
	default:
		return nil, fmt.Errorf("%w: a purpose ur connect does not ask", ErrConnectRefused)
	}
	flow, err := connector.Begin(ctx, args)
	if err != nil {
		return nil, err
	}
	return daemonConnectionSignIn(ctx, call, connector, flow, nil)
}

// The person's Replace of the connection labeled label (§25.7's A lost device): what a revoked device may hold ended at
// the provider first, then the sign-in as the same account (see the file header). Without a caller to open the page
// nothing is ended.
func daemonConnectionReplace(ctx context.Context, call *DaemonCall, sidecar *Sidecar, label string) (*DaemonConnectionConnected, error) {
	if daemonConnectionOrigin(call) != SidecarActConfirmed {
		// before anything is read or ended (§25.5's Who)
		return nil, ErrConnectRefused
	}
	connector, err := sidecar.Connector()
	if err != nil {
		return nil, err
	}
	replace, err := sidecar.ConnectionReplace()
	if err != nil {
		return nil, err
	}
	view, err := daemonConnectionView(ctx, sidecar, label)
	if err != nil {
		return nil, err
	}
	return daemonConnectionReplaceRun(ctx, call, connector, replace, view.RepoId)
}

// daemonConnectionReplace over the components it found, of repoId's connection.
func daemonConnectionReplaceRun(ctx context.Context, call *DaemonCall, connector *Connector, replace *ConnectionReplace, repoId Id) (*DaemonConnectionConnected, error) {
	if call.Notify == nil {
		return nil, errDaemonConnectionNoBrowser
	}
	replacing, err := replace.Begin(ctx, &ConnectionReplaceArgs{Origin: daemonConnectionOrigin(call), RepoId: repoId})
	if err != nil {
		return nil, err
	}
	if replacing.Flow == nil {
		return nil, errDaemonConnectionNoLoopback
	}
	return daemonConnectionSignIn(ctx, call, connector, replacing.Flow, replacing.Pages)
}

// The person's answer that the connection labeled label need not be replaced.
func daemonConnectionReplaceDismiss(ctx context.Context, call *DaemonCall, sidecar *Sidecar, label string) (*DaemonConnectionDismissed, error) {
	replace, err := sidecar.ConnectionReplace()
	if err != nil {
		return nil, err
	}
	view, err := daemonConnectionView(ctx, sidecar, label)
	if err != nil {
		return nil, err
	}
	if err := replace.Dismiss(ctx, daemonConnectionOrigin(call), view.RepoId); err != nil {
		return nil, err
	}
	return &DaemonConnectionDismissed{Label: view.Label}, nil
}

// A begun sign-in run to its end: its page sent to the caller to open, with the pages where the person removes the app
// first where there are any, then its loopback's one redirect awaited and completed. The flow is closed.
func daemonConnectionSignIn(ctx context.Context, call *DaemonCall, connector *Connector, flow *ConnectFlow, pages []*ServiceRevocationPage) (*DaemonConnectionConnected, error) {
	defer flow.Close()
	if flow.Loopback() == nil {
		return nil, errDaemonConnectionNoLoopback
	}
	if err := call.Notify(DaemonNotifyConnectionsConnectBrowser, &DaemonConnectionBrowser{
		Url:         flow.AuthorizationUrl(),
		RedirectUri: flow.RedirectUri(),
		ExpiresAtMs: flow.request.expiresAt.UnixMilli(),
		Pages:       pages,
	}); err != nil {
		return nil, errDaemonConnectionNoBrowser
	}
	redirect, err := daemonConnectionRedirect(ctx, call, connector, flow)
	if err != nil {
		return nil, err
	}
	result, err := flow.Complete(ctx, redirect.String())
	if err != nil {
		return nil, err
	}
	connected := &DaemonConnectionConnected{FeaturesOff: slices.Clone(result.FeaturesOff)}
	if connected.FeaturesOff == nil {
		connected.FeaturesOff = []string{}
	}
	if result.Entry != nil {
		me, _, err := flow.store.member(false)
		if err != nil {
			return nil, err
		}
		definition, err := flow.store.Definition(result.Entry.Connection)
		if err != nil && !errors.Is(err, ErrConnectionService) {
			return nil, err
		}
		connected.Connection = connectionViewOf(result.Entry, definition, me.Platform)
	}
	return connected, nil
}

// The loopback's one redirect, awaited as the person's time: refused once the request's FlowLifetime has passed, once the
// flow ended, once the call's context ended, and once its caller left.
func daemonConnectionRedirect(ctx context.Context, call *DaemonCall, connector *Connector, flow *ConnectFlow) (*url.URL, error) {
	resume := daemonPersonWait(ctx)
	defer resume()
	if !connector.clock.Now().Before(flow.request.expiresAt) {
		return nil, ErrConnectFlowExpired
	}
	redirect, err := flow.awaitRedirect(ctx, connector.clock, call.SessionDone)
	if err == errConnectFlowLeft {
		return nil, errDaemonConnectionCallerLeft
	}
	return redirect, err
}

// Every feature definition names, in its order.
func daemonConnectionFeatureNames(definition *ServiceDefinition) []string {
	names := make([]string, 0, len(definition.Features))
	for _, feature := range definition.Features {
		names = append(names, feature.Name)
	}
	return names
}
