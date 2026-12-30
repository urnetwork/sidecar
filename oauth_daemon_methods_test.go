//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A daemon over a real socket hosting core as its one network, serving the connection methods.
func startTestConnectionsDaemon(t *testing.T, core *Sidecar, networkId Id) *DaemonClient {
	t.Helper()
	started := startTestDaemon(t, nil)
	for _, method := range DaemonConnectionMethods() {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := started.daemon.AddSidecar(networkId, core); err != nil {
		t.Fatal(err)
	}
	return dialTestDaemon(t, started, DaemonModeControl)
}

// One call's raw answer, failing the test on an RPC error.
func callTestConnections(t *testing.T, client *DaemonClient, method string, params any, confirmed bool) json.RawMessage {
	t.Helper()
	raw := json.RawMessage{}
	if err := client.Call(t.Context(), method, params, confirmed, &raw); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	return raw
}

// The refusal a raw answer carries, failing the test where it carries none.
func requireTestConnectionsRefusal(t *testing.T, raw json.RawMessage, code string) *DaemonConnectionRefusalReply {
	t.Helper()
	reply := &DaemonConnectionRefusalReply{}
	if err := json.Unmarshal(raw, reply); err != nil || reply.Refusal == nil || reply.Refusal.Code != code {
		t.Fatalf("the answer %s is not the refusal %s", raw, code)
	}
	return reply
}

// The second usable route of connected services, ur's: a control session over the daemon's own socket asks
// connections.ls of the network's Sidecar, a desktop of the member that saved a Google connection, and gets that
// connection as the consenting member's verified read shows it, with the repo id that names it for an act, its route
// and when it was connected and its refresh token written, and never the token; connections.show answers it by its label,
// and a label of no connection is not_found.
func TestDaemonConnectionsListAndShowOverTheSocket(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	client := startTestConnectionsDaemon(t, read.core, *read.core.networkId)

	raw := callTestConnections(t, client, DaemonMethodConnectionsLs, &DaemonConnectionsParams{}, false)
	if strings.Contains(string(raw), "synthetic-refresh") || strings.Contains(string(raw), "109876543210987654321") ||
		strings.Contains(string(raw), "subject") || strings.Contains(string(raw), "refresh_token") || strings.Contains(string(raw), "client_id") {
		t.Fatalf("connections.ls carried a token or an identifier it keeps: %s", raw)
	}
	views := []*ConnectionView{}
	if err := json.Unmarshal(raw, &views); err != nil || len(views) != 1 {
		t.Fatalf("connections.ls answered %s: %v", raw, err)
	}
	view := views[0]
	if view.Label != "personal" || view.Service != "google" || view.State != ConnectionStateActive || view.RepoId == (Id{}) ||
		view.Egress == "" || view.ConnectedAtMs <= 0 || view.RefreshedAtMs <= 0 || len(view.Features) != 1 ||
		view.Features[0].Name != "calendar" || !view.Features[0].On {
		t.Fatalf("connections.ls answered %s", raw)
	}
	statuses, err := read.core.ConnectionStatuses(t.Context())
	if err != nil || len(statuses) != 1 || statuses[0].Label != view.Label || statuses[0].Account != view.Account {
		t.Fatalf("the view is not the status the same read shows: %v, %v", statuses, err)
	}

	shown := &ConnectionView{}
	raw = callTestConnections(t, client, DaemonMethodConnectionsShow, &DaemonConnectionLabelParams{Label: "personal"}, false)
	if err := json.Unmarshal(raw, shown); err != nil || shown.RepoId != view.RepoId || shown.Label != "personal" {
		t.Fatalf("connections.show answered %s: %v", raw, err)
	}
	raw = callTestConnections(t, client, DaemonMethodConnectionsShow, &DaemonConnectionLabelParams{Label: "nothing"}, false)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeNotFound)
}

// A withdrawn consent refuses the list over the socket as it refuses the core's own read: nothing of the connection
// comes back.
func TestDaemonConnectionsListRefusesWithdrawnConsent(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	client := startTestConnectionsDaemon(t, read.core, *read.core.networkId)
	read.withdraw()
	raw := callTestConnections(t, client, DaemonMethodConnectionsLs, &DaemonConnectionsParams{}, false)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeRefused)
	if strings.Contains(string(raw), "personal") {
		t.Fatalf("a refused list named the connection: %s", raw)
	}
}

// connections.statuses answers what the app's own core reads and refuses with its error once the member's consent is
// gone; connections.services.shown refuses the same way where the device holds no verified policy to read a text from.
func TestDaemonConnectionsStatusesAnswerAsTheCoreReads(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	client := startTestConnectionsDaemon(t, read.core, *read.core.networkId)
	statuses, err := read.core.ConnectionStatuses(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(statuses)
	if err != nil {
		t.Fatal(err)
	}
	if raw := callTestConnections(t, client, DaemonMethodConnectionsStatuses, &DaemonConnectionsParams{}, false); string(raw) != string(want) {
		t.Fatalf("connections.statuses answered %s, want %s", raw, want)
	}
	refused := func(method string, params any, want error) {
		t.Helper()
		var rpcErr *DaemonRpcError
		raw := json.RawMessage{}
		if err := client.Call(t.Context(), method, params, false, &raw); !errors.As(err, &rpcErr) || !strings.Contains(rpcErr.Message, want.Error()) {
			t.Fatalf("%s answered %s, %v, want %v", method, raw, err, want)
		}
	}
	_, shownErr := read.core.ConnectionServicesWithDisclosures(t.Context(), "en")
	if shownErr == nil {
		t.Fatal("the fixture's core showed services with no policy")
	}
	refused(DaemonMethodConnectionsServicesShown, &DaemonConnectionServicesShownParams{Locale: "en"}, shownErr)
	read.withdraw()
	refused(DaemonMethodConnectionsStatuses, &DaemonConnectionsParams{}, ErrConnectionRefused)
}

// The acts are a person's: an unconfirmed control call of connect, disconnect, replace or the route is refused before its
// handler runs; confirmed on a Sidecar with no connected services' components, each refuses unavailable and changes
// nothing; and a Sidecar that is not enrolled answers not_enrolled to a list.
func TestDaemonConnectionsActsRefuseFailClosed(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	client := startTestConnectionsDaemon(t, read.core, *read.core.networkId)
	for _, method := range []string{DaemonMethodConnectionsDisconnect, DaemonMethodConnectionsConnect, DaemonMethodConnectionsEgress, DaemonMethodConnectionsLeave,
		DaemonMethodConnectionsAnswer, DaemonMethodConnectionsReplaceDismiss} {
		var rpcErr *DaemonRpcError
		err := client.Call(t.Context(), method, map[string]any{}, false, nil)
		if !errors.As(err, &rpcErr) || rpcErr.Code != DaemonRpcConfirmationRequired {
			t.Fatalf("%s unconfirmed: %v", method, err)
		}
	}
	raw := callTestConnections(t, client, DaemonMethodConnectionsDisconnectPlan, &DaemonConnectionLabelParams{Label: "personal"}, false)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	view, err := read.core.ConnectionViewByLabel(t.Context(), "personal")
	if err != nil {
		t.Fatal(err)
	}
	raw = callTestConnections(t, client, DaemonMethodConnectionsDisconnect, &DaemonConnectionDisconnectParams{RepoId: view.RepoId}, true)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	raw = callTestConnections(t, client, DaemonMethodConnectionsLeavePlan, &DaemonConnectionsParams{}, false)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	raw = callTestConnections(t, client, DaemonMethodConnectionsLeave, &DaemonConnectionLeaveParams{RepoIds: []Id{view.RepoId}}, true)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	if err := client.Call(t.Context(), DaemonMethodConnectionsLeave, &DaemonConnectionLeaveParams{}, true, nil); err == nil {
		t.Fatal("a leave that lists nothing it was shown was taken")
	}
	raw = callTestConnections(t, client, DaemonMethodConnectionsConnect, &DaemonConnectionConnectParams{Service: "google"}, true)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	raw = callTestConnections(t, client, DaemonMethodConnectionsEgress, &DaemonConnectionEgressParams{Label: "personal",
		Egress: AclComputeEgressDirect}, true)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	raw = callTestConnections(t, client, DaemonMethodConnectionsAnswer, &DaemonConnectionAnswerParams{RequestId: "a-card",
		Answer: ConnectionRequestAnswer{Answer: ConnectionRequestDeclined}}, true)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	raw = callTestConnections(t, client, DaemonMethodConnectionsReplaceLs, &DaemonConnectionsParams{}, false)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	raw = callTestConnections(t, client, DaemonMethodConnectionsConnect, &DaemonConnectionConnectParams{Purpose: ConnectPurposeReplace, Label: "personal"}, true)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	raw = callTestConnections(t, client, DaemonMethodConnectionsReplaceDismiss, &DaemonConnectionReplaceDismissParams{RepoId: view.RepoId}, true)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeUnavailable)
	if after, err := read.core.ConnectionViewByLabel(t.Context(), "personal"); err != nil || after.Egress != view.Egress {
		t.Fatalf("a refused route change changed the connection: %v, %v", after, err)
	}

	unenrolled := testComputeSidecar()
	unenrolled.compute.Store(newSidecarComputeComponents(unenrolled, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectionComponentName, func(*Sidecar) (*ConnectionStore, error) {
			return read.device.store, nil
		}, nil),
	}))
	other := startTestConnectionsDaemon(t, unenrolled, NewId())
	raw = callTestConnections(t, other, DaemonMethodConnectionsLs, &DaemonConnectionsParams{}, false)
	requireTestConnectionsRefusal(t, raw, DaemonConnectionCodeNotEnrolled)
}

// Each refusal names its code and only what may be shown: a disclosure's id, version and summary, a connected
// service's message; an error that is no refusal answers none.
func TestDaemonConnectionRefusalCodes(t *testing.T) {
	for _, c := range []struct {
		err  error
		code string
	}{
		{err: ErrSidecarNoIdentity, code: DaemonConnectionCodeNotEnrolled},
		{err: ErrConnectionNotFound, code: DaemonConnectionCodeNotFound},
		{err: ErrConnectionRequestNotFound, code: DaemonConnectionCodeNotFound},
		{err: fmt.Errorf("%w: no answer", ErrConnectionRequestAnswer), code: DaemonConnectionCodeInvalid},
		{err: ErrConnectionDisconnectChanged, code: DaemonConnectionCodeChanged},
		{err: ErrPlanNotRevoked, code: DaemonConnectionCodeNotRevoked},
		{err: ErrConnectionNotRevoked, code: DaemonConnectionCodeNotRevoked},
		{err: ErrConnectionMaxCount, code: DaemonConnectionCodeMaxCount},
		{err: ErrConnectionLabelTaken, code: DaemonConnectionCodeLabelTaken},
		{err: ErrConnectionService, code: DaemonConnectionCodeNoService},
		{err: ErrConnectDeclined, code: DaemonConnectionCodeDeclined},
		{err: ConnectRefusalText("access_denied", 0, nil, "", false), code: DaemonConnectionCodeDeclined},
		{err: connectionReplaceEnded(ErrConnectDeclined), code: DaemonConnectionCodeDeclined},
		{err: ErrConnectFlowExpired, code: DaemonConnectionCodeExpired},
		{err: ErrConnectRedirect, code: DaemonConnectionCodeRedirect},
		{err: fmt.Errorf("%w: another nonce", ErrConnectIdToken), code: DaemonConnectionCodeRedirect},
		{err: ErrConnectionRefused, code: DaemonConnectionCodeRefused},
		{err: ErrConnectRefused, code: DaemonConnectionCodeRefused},
		{err: ErrConnectionInvalid, code: DaemonConnectionCodeInvalid},
		{err: ErrComputePolicyUnread, code: DaemonConnectionCodePolicyUnread},
		{err: ErrComputeComponentUnavailable, code: DaemonConnectionCodeUnavailable},
		{err: serviceRefusal(ServiceCodeFeatureMissing, nil, "no feature to add"), code: string(ServiceCodeFeatureMissing)},
		{err: errDaemonConnectionCallerLeft, code: DaemonConnectionCodeDeclined},
	} {
		if code := ConnectionRefusalCode(c.err); code != c.code {
			t.Errorf("%v answered %q, want %q", c.err, code, c.code)
		}
	}
	reply := NewDaemonConnectionRefusalReply(&DisclosureRequiredError{Id: "connect:google", Version: 3, Summary: "Google sees your account"})
	if reply == nil || reply.Refusal.Code != ComputeDisclosureCodeRequired || reply.Refusal.Disclosure != "connect:google" ||
		reply.Refusal.Version != 3 || reply.Refusal.Summary != "Google sees your account" {
		t.Fatalf("a disclosure's refusal: %+v", reply)
	}
	reply = NewDaemonConnectionRefusalReply(serviceRefusal(ServiceCodeRefused, errors.New("a cause the reply never names"), "the network's policy does not let its members connect this service"))
	if reply == nil || reply.Refusal.Message != "the network's policy does not let its members connect this service" {
		t.Fatalf("a service's refusal: %+v", reply)
	}
	if reply := NewDaemonConnectionRefusalReply(errors.New("a fault that is no refusal")); reply != nil {
		t.Fatalf("a fault answered a refusal: %+v", reply)
	}
	// whatever stopped a sign-in after the old ones ended, their end is told
	for cause, code := range map[error]string{ErrConnectDeclined: DaemonConnectionCodeDeclined, errors.New("a fault"): DaemonConnectionCodeUnavailable} {
		if reply := NewDaemonConnectionRefusalReply(connectionReplaceEnded(cause)); reply == nil || !reply.OldEnded || reply.Refusal.Code != code {
			t.Fatalf("%v after the old sign-ins ended: %+v", cause, reply)
		}
	}
	if reply := NewDaemonConnectionRefusalReply(ErrConnectionNotRevoked); reply == nil || reply.OldEnded {
		t.Fatalf("an old sign-in that was not ended: %+v", reply)
	}
}

// Who asked, as the connection methods take it: only a person's app or terminal that says its person confirmed. A session
// that acts as an agent, one of a hosted machine's container, a hook and MCP are nobody's word, whatever they say.
func TestDaemonConnectionOriginIsAPersonsAlone(t *testing.T) {
	for _, c := range []struct {
		name      string
		hello     *DaemonHello
		confirmed bool
		want      SidecarActOrigin
	}{
		{name: "a person", hello: &DaemonHello{Mode: DaemonModeControl}, confirmed: true, want: SidecarActConfirmed},
		{name: "a person who confirmed nothing", hello: &DaemonHello{Mode: DaemonModeControl}, want: SidecarActUnconfirmed},
		{name: "an agent", hello: &DaemonHello{Mode: DaemonModeControl, Agent: "coder"}, confirmed: true, want: SidecarActUnconfirmed},
		{name: "a container", hello: &DaemonHello{Mode: DaemonModeControl, fromContainer: true}, confirmed: true, want: SidecarActUnconfirmed},
		{name: "a hook", hello: &DaemonHello{Mode: DaemonModeHook}, confirmed: true, want: SidecarActHook},
		{name: "mcp", hello: &DaemonHello{Mode: DaemonModeMcp}, confirmed: true, want: SidecarActMcp},
	} {
		if got := daemonConnectionOrigin(&DaemonCall{Hello: c.hello, Confirmed: c.confirmed}); got != c.want {
			t.Errorf("%s is %v, want %v", c.name, got, c.want)
		}
	}
}

// Every read a person's connections screen or ur asks of the daemon is made again where a change of the network's holds
// the first: the list, one connection, the plan of its disconnect, the sign-in again that finds it by its label, and the
// services to choose from with and without their disclosures.
func TestDaemonConnectionReadsWaitOutAChange(t *testing.T) {
	read := newTestConnectionStatusRead(t)
	began := errors.New("the sign-in began")
	clock := &testConnectionWaitClock{Clock: RealClock{}, now: time.Now()}
	read.core.compute.Store(newSidecarComputeComponents(read.core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectionComponentName, func(*Sidecar) (*ConnectionStore, error) {
			return read.device.store, nil
		}, nil),
		newSidecarComputeRegistration(connectComponentName, func(*Sidecar) (*connectComponent, error) {
			// asked for the member first, and by the sign-in once the connection was found
			return &connectComponent{connector: &Connector{store: func() (*ConnectionStore, error) {
				if clock.waits == 0 {
					return read.device.store, nil
				}
				return nil, began
			}}}, nil
		}, nil),
	}))
	catalogue := newTestConnectionServiceWorld(t)
	catalogue.offer(1, testConnectionServiceDefinitions(),
		testConnectionServiceDisclosure("connect:zeta", 1, "Zeta summary"), testConnectionServiceDisclosure("connect:alpha", 1, "Alpha summary"))
	read.core.clock, catalogue.core.clock = clock, clock
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonConnectionMethods() {
		methods[method.Name] = method
	}
	for _, row := range []struct {
		core    *Sidecar
		method  string
		params  any
		refusal string
		err     error
	}{
		{core: read.core, method: DaemonMethodConnectionsLs, params: &DaemonConnectionsParams{}},
		{core: read.core, method: DaemonMethodConnectionsShow, params: &DaemonConnectionLabelParams{Label: "personal"}},
		// the read found the connection, and this core has nothing that ends one
		{core: read.core, method: DaemonMethodConnectionsDisconnectPlan, params: &DaemonConnectionLabelParams{Label: "personal"}, refusal: DaemonConnectionCodeUnavailable},
		{core: read.core, method: DaemonMethodConnectionsConnect, params: &DaemonConnectionConnectParams{Purpose: ConnectPurposeUseHere, Label: "personal"}, err: began},
		{core: catalogue.core, method: DaemonMethodConnectionsServices, params: &DaemonConnectionsParams{}},
		{core: read.core, method: DaemonMethodConnectionsStatuses, params: &DaemonConnectionsParams{}},
		{core: catalogue.core, method: DaemonMethodConnectionsServicesShown, params: &DaemonConnectionServicesShownParams{}},
	} {
		params, err := json.Marshal(row.params)
		if err != nil {
			t.Fatal(err)
		}
		held := true
		release := func() {
			if held {
				held = false
				row.core.enrollLock.Unlock()
			}
		}
		row.core.enrollLock.Lock()
		clock.waits, clock.change = 0, release
		result, err := methods[row.method].Handler(t.Context(), &DaemonCall{
			Hello: &DaemonHello{Mode: DaemonModeControl}, Params: params, Sidecar: row.core, Confirmed: true,
			Notify: func(string, any) error { return nil },
		})
		release()
		refusal := ""
		if reply, ok := result.(*DaemonConnectionRefusalReply); ok && reply.Refusal != nil {
			refusal = reply.Refusal.Code
		}
		if !errors.Is(err, row.err) || refusal != row.refusal || clock.waits != 1 {
			t.Errorf("%s beside a change answered %+v, refusal %q, %v, after %d waits", row.method, result, refusal, err, clock.waits)
		}
	}
}

// A person who asks ur, or an app over its daemon, for their connections, their services or their calendars has the device
// fetch a newer signed policy, whatever the answer. The app's own words for the connections it holds ask for none. Reading
// events, which agents and programs do on schedules of their own, is no look that brings the next fetch forward.
func TestDaemonReadsOfServicesAskForANewerPolicy(t *testing.T) {
	fixture := newTestConnectionServiceWorld(t)
	// each read ends at once: this world has no connections and no calendars to read
	left, leave := context.WithCancel(t.Context())
	leave()
	methods := map[string]*DaemonMethod{}
	for _, method := range slices.Concat(DaemonConnectionMethods(), DaemonCalendarMethods(), DaemonCalendarListMethods(nil)) {
		methods[method.Name] = method
	}
	for name, want := range map[string]struct{ asks, looks bool }{
		DaemonMethodConnectionsLs:            {asks: true, looks: true},
		DaemonMethodConnectionsServices:      {asks: true, looks: true},
		DaemonMethodConnectionsServicesShown: {asks: true, looks: true},
		DaemonMethodCalendarLinkLs:           {asks: true, looks: true},
		DaemonMethodCalendarList:             {asks: true},
		DaemonMethodConnectionsStatuses:      {},
		DaemonMethodConnectionsReplaceLs:     {},
	} {
		fixture.installComponents(true, true)
		_, err := methods[name].Handler(left, &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 1},
			Params: json.RawMessage("{}"), Sidecar: fixture.core})
		if looks := len(fixture.gate.newerWanted) != 0; fixture.wanted() != want.asks || looks != want.looks {
			t.Errorf("%s asks for a newer policy: %t, as a look: %t, want %+v (%v)", name, fixture.wanted(), looks, want, err)
		}
	}
}
