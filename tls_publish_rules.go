//go:build !sidecar_http && !ios_extension

// Sign-in at the TLS edge's rules as a person sets them and the apps read them (§13.10's --sign-in, --route and
// --visitors-pay; owner decisions 811 to 813; the owner's answer to tls-signin-plan-route-table-store, QD-1508): the
// operations `ur bridge public-tls`, the daemon's tls methods (daemon_tls.go) and the sdk's local backend all run, so
// each surface takes one path.
//
//	state    TlsSignInState, read only: the network's published names with their grants' audience, app mode, open
//	         routes and visitors-pay mode as the gates read them (AclState.PublishedNames), each joined with the tls
//	         block's route table and invite list as this device compiled them, whether this device publishes it, and
//	         whether this device is a config writer, so it may set rules
//	routes   SetTlsRoutes makes an endpoint's route table the routes given, and SetTlsInvites its invite list the
//	         invites given, through the tls block's in-place edit and its save (acl_tls_block_edit.go,
//	         acl_tls_block_save.go): the person's confirmed act alone, refused from MCP, a hook and an unconfirmed call
//	         before anything is read (D-CORE-13); and in the network the call names alone, whose names the person saw:
//	         a Sidecar enrolled in another network or none by the save saves nothing (ErrTlsSignInWrongNetwork)
//	publish  PublishTlsSignIn writes the routes and invites a publish names first, on the same confirmation, then
//	         publishes, the grant's open_routes read from the routes given, or from the endpoint's table where the call
//	         names none, and false under an audience that signs no visitor in
//
// A device that is no config writer, or an IT admin's, whose role does not change the policy (§7.5), saves nothing and
// answers not_config_writer, which is no error: a publish goes on, an admin's device sets the rules, and until then the
// front serves every route required, since a grant whose open_routes its table does not back opens nothing
// (tls_audience.go). The answers carry names, routes and invites, never a token, a grant's bytes or a key, and nothing
// here logs an email, an invite's hash or an address (I-7, I-13). Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a rules write came to.
const (
	// The config writer signed the change.
	TlsSignInRulesSaved = "saved"
	// The block already held what was asked, so nothing was signed.
	TlsSignInRulesUnchanged = "unchanged"
	// This device is no config writer: nothing was saved, and an admin's device must set the rules. Until then the
	// front serves every route required.
	TlsSignInRulesNotConfigWriter = "not_config_writer"
)

// Routes or invites that are none the tls block could hold, or that mean nothing for the publish they ride: refused
// before anything is read or filed. The text names no route, invite or name (I-13).
var ErrTlsSignInRulesInvalid = errors.New("tls sign-in rules refused")

// The call named a network this Sidecar does not act on, or no longer acted on by the save: nothing was saved. The text
// names no network.
var ErrTlsSignInWrongNetwork = errors.New("tls sign-in: this device acts on another network")

// One route of an endpoint's table as a person sets it and the state answers it.
type TlsSignInRoute struct {
	// "/", or "/" and segments, as acl_tls_block.go's grammar writes a prefix.
	Prefix string `json:"prefix"`
	// required, optional or public.
	Mode string `json:"mode"`
}

// One endpoint as the network's rules and this device's config give it (BR5's state).
type TlsSignInEndpoint struct {
	// tls/<port>/<host>, as ParseSocketName spells it.
	Name string `json:"name"`
	Host string `json:"host"`
	Port int    `json:"port"`
	// The URL this device publishes it at; empty where this device does not publish it.
	Url string `json:"url,omitempty"`
	// This device publishes it now.
	Published bool `json:"published"`
	// Some rule of the network gives the name a publish grant (AclState.PublishedNames lists it).
	Granted bool `json:"granted"`
	// The one device that the rules let publish the name, where that is another of this member's own, a cloud computer
	// too: it alone re-files the name's sign-in. nil where they let several, or it is somebody else's.
	Publisher *Id `json:"publisher,omitempty"`
	// Every grant the rules give the name agrees. False is the closed reading the gates take.
	Agreed bool `json:"agreed"`
	// The grants' audience, app mode, open routes and visitors-pay mode where they agree: empty, false and off where
	// no rule gives one, and the closed reading AclPublishedName gives where they disagree.
	Audience    string `json:"audience,omitempty"`
	AppMode     string `json:"app_mode,omitempty"`
	OpenRoutes  bool   `json:"open_routes"`
	VisitorPays string `json:"visitor_pays"`
	// Visitors' paying was turned off on this device, and api has not ended yet what they agreed to pay: connections
	// that were open then still cost them (TlsPublishResult.ChargesToEnd).
	ChargesPending bool `json:"charges_pending,omitempty"`
	// When the last of the grants ends, ms since the epoch; 0 for none, and where one has no end.
	ExpiresMs int64 `json:"expires_ms,omitempty"`
	// The route table as this device compiled it, sorted by prefix, "/" required where the table sets none.
	Routes []TlsSignInRoute `json:"routes"`
	// The invite list as this device compiled it: lowercase emails in the order written.
	Invites []string `json:"invites"`
}

// The network's sign-in state as this device reads it (TlsSignInState).
type TlsSignInState struct {
	// This device may save the policy at the newest verified state (CheckAclPolicyWriter), so it may set routes and
	// invites (BR5's may_edit_rules). A save may still answer not_config_writer, where the config repo's host takes no signed
	// exact-head commit.
	MayEditRules bool `json:"may_edit_rules"`
	// It may not because of its member's role (ErrAclPolicyRole), so the person asks an Owner, an Admin or a Network
	// admin; false where another device of theirs may.
	RoleRefused bool `json:"role_refused,omitempty"`
	// In (host, port) order.
	Endpoints []*TlsSignInEndpoint `json:"endpoints"`
}

// A rules write's answer.
type TlsSignInRulesResult struct {
	// TlsSignInRulesSaved, TlsSignInRulesUnchanged or TlsSignInRulesNotConfigWriter.
	Rules string `json:"rules"`
	// Under not_config_writer, the member's role is why (TlsSignInState.RoleRefused).
	RoleRefused bool `json:"role_refused,omitempty"`
	// The routes open some route and the endpoint's grant carries no open_routes, so the front serves every route
	// required until a publish of the name asks for it (BR5's grant_needed).
	GrantNeeded bool `json:"grant_needed,omitempty"`
}

// What PublishTlsSignIn asks: a publish, and the endpoint's routes and invites to write before it.
type TlsSignInPublishSettings struct {
	// The publish. Its OpenRoutes is not read: PublishTlsSignIn sets it (the file header's publish row).
	Publish *TlsPublishSettings
	// The endpoint's route table, set whole; nil leaves the table as the block holds it, and then gives open_routes.
	Routes []TlsSignInRoute
	// The endpoint's invite list, set whole; nil leaves it as the block holds it.
	Invites []string
	// Where the call comes from: routes and invites are written only on the person's confirmation (D-CORE-13).
	Origin SidecarActOrigin
}

// What PublishTlsSignIn came to.
type TlsSignInPublishResult struct {
	// The publish; nil while its request waits for a person.
	Publish *TlsPublishResult
	// The approval the publish's request waits on: ur approve <id> on an approval-capable device, then the same call
	// again, which carries on from there.
	ApprovalId *Id
	// What became of the routes and invites the call named: TlsSignInRulesSaved, TlsSignInRulesUnchanged or
	// TlsSignInRulesNotConfigWriter; empty where it named none.
	Rules string
	// As TlsSignInRulesResult's.
	RoleRefused bool
}

// routes as the tls block holds them, checked as the parse would check them: a mode the block names, a prefix its
// grammar takes, none twice, and no more than an endpoint's table holds. ErrTlsSignInRulesInvalid otherwise.
func ParseTlsSignInRoutes(routes []TlsSignInRoute) ([]AclTlsRoute, error) {
	parsed := []AclTlsRoute{}
	for _, route := range routes {
		mode, err := ParseAclTlsRouteMode(route.Mode)
		if err != nil {
			return nil, fmt.Errorf("%w: a route's mode is required, optional or public", ErrTlsSignInRulesInvalid)
		}
		parsed = append(parsed, AclTlsRoute{Prefix: route.Prefix, Mode: mode})
	}
	if err := aclTlsEditCheckRoutes(parsed); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTlsSignInRulesInvalid, err)
	}
	return parsed, nil
}

// routes as a person sets them and the state answers them, in the order given.
func TlsSignInRoutesOf(routes []AclTlsRoute) []TlsSignInRoute {
	signInRoutes := []TlsSignInRoute{}
	for _, route := range routes {
		signInRoutes = append(signInRoutes, TlsSignInRoute{Prefix: route.Prefix, Mode: route.Mode.String()})
	}
	return signInRoutes
}

// invites as the tls block holds them: each lowercased and kept once, in the order given, each an email, and no more
// than an endpoint holds. ErrTlsSignInRulesInvalid otherwise.
func ParseTlsSignInInvites(invites []string) ([]string, error) {
	folded, err := aclTlsEditInvites(invites)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTlsSignInRulesInvalid, err)
	}
	return folded, nil
}

// Whether some route of routes is optional or public, what a publish grant's open_routes says (§13.7's routes row).
func tlsSignInRoutesOpen(routes []AclTlsRoute) bool {
	return slices.ContainsFunc(routes, func(route AclTlsRoute) bool {
		return route.Mode == AclTlsRouteModeOptional || route.Mode == AclTlsRouteModePublic
	})
}

// name as the tls block keys it: a tls/<port>/<host> socket name, canonical. ErrTlsSignInRulesInvalid for any other.
func tlsSignInEndpointName(name string) (string, error) {
	canonical, namespace, err := ParseSocketName(name)
	if err != nil || namespace != SocketNamespaceTls || !aclTlsEndpointName(canonical) {
		return "", fmt.Errorf("%w: an endpoint is a tls/<port>/<host> name", ErrTlsSignInRulesInvalid)
	}
	return canonical, nil
}

// What the sign-in operations read and write: the Sidecar's parts, or a test's. Safe for concurrent use.
type tlsSignInBackend interface {
	// The network's published names at now (AclState.PublishedNames); an error where no verified state is there.
	publishedNames(now time.Time) ([]*AclPublishedName, error)
	// The local policy this device compiled, which holds the tls block; nil where none compiled.
	local() *AclLocalPolicy
	// This device's live publishes.
	publishes() []*TlsPublishResult
	// Whether the device is another of this member's own: theirs by its row, or a cloud computer that they sponsor.
	ownOther(deviceId Id) bool
	// Nil where this device may save the policy at the newest verified state, else why not: ErrConfigWriterNotWriter,
	// ErrAclPolicyRole for its member's role.
	mayEditRules() error
	// Sidecar.SaveTlsBlock: the base's pin, nil where the edit changes nothing.
	saveTlsBlock(ctx context.Context, edit func(source []byte) ([]byte, error), origin SidecarActOrigin) (*bridge.AuthPin, error)
	// Waits until until holds of the local policy, as the policy a save changed is compiled after the save returns:
	// bounded, and with no error where it ends first, since what was saved stands either way.
	awaitLocal(ctx context.Context, until func(local *AclLocalPolicy) bool)
	now() time.Time
}

// The network's sign-in state through backend (the file header's state row).
func tlsSignInStateOf(backend tlsSignInBackend) (*TlsSignInState, error) {
	now := backend.now()
	names, err := backend.publishedNames(now)
	if err != nil {
		return nil, fmt.Errorf("%w: no verified config to read the network's names from", ErrTlsPublishUnavailable)
	}
	local := backend.local()
	endpoints := map[string]*TlsSignInEndpoint{}
	endpointOf := func(name string, host string, port int) *TlsSignInEndpoint {
		endpoint, ok := endpoints[name]
		if !ok {
			endpoint = &TlsSignInEndpoint{Name: name, Host: host, Port: port, VisitorPays: TlsPublishVisitorPaysOff}
			endpoints[name] = endpoint
		}
		return endpoint
	}
	for _, published := range names {
		name := "tls/" + strconv.Itoa(published.Port) + "/" + published.Host
		if name == tlsSystemPublishName {
			// the system publish's, which §13.9 fixes and no person's rules reach
			continue
		}
		endpoint := endpointOf(name, published.Host, published.Port)
		endpoint.Granted = true
		if len(published.Publishers) == 1 && backend.ownOther(published.Publishers[0]) {
			publisher := published.Publishers[0]
			endpoint.Publisher = &publisher
		}
		endpoint.Agreed = published.Agreed
		endpoint.Audience = tlsPublishAudienceWord(published.Audience)
		switch published.AppMode {
		case protocol.AclAppMode_ACL_APP_MODE_UNSPECIFIED:
		case protocol.AclAppMode_ACL_APP_MODE_HTTP:
			endpoint.AppMode = TlsPublishAppModeHttp
		case protocol.AclAppMode_ACL_APP_MODE_RAW:
			endpoint.AppMode = TlsPublishAppModeRaw
		}
		endpoint.OpenRoutes = published.OpenRoutes
		if word := aclVisitorPaysWord(published.VisitorPays); word != "" {
			endpoint.VisitorPays = word
		}
		if !AclGrantHasNoEnd(published.ExpiresMs) {
			endpoint.ExpiresMs = published.ExpiresMs
		}
	}
	for _, publish := range backend.publishes() {
		host, port, ok := tlsSignInHostPort(publish.Name)
		if !ok {
			continue
		}
		endpoint := endpointOf(publish.Name, host, port)
		endpoint.Published, endpoint.Publisher = true, nil
		endpoint.Url = publish.Url
		endpoint.ChargesPending = publish.ChargesToEnd
	}
	if local != nil && local.Tls != nil {
		// an endpoint whose rules a person set before any grant names it
		for _, written := range local.Tls.Endpoints {
			if host, port, ok := tlsSignInHostPort(written.Name); ok {
				endpointOf(written.Name, host, port)
			}
		}
	}
	mayNotEdit := backend.mayEditRules()
	state := &TlsSignInState{MayEditRules: mayNotEdit == nil, RoleRefused: errors.Is(mayNotEdit, ErrAclPolicyRole), Endpoints: []*TlsSignInEndpoint{}}
	for _, endpoint := range endpoints {
		rules := local.TlsEndpointRules(endpoint.Name)
		endpoint.Routes = TlsSignInRoutesOf(rules.Routes)
		endpoint.Invites = slices.Clone(rules.Invites)
		state.Endpoints = append(state.Endpoints, endpoint)
	}
	slices.SortFunc(state.Endpoints, func(a *TlsSignInEndpoint, b *TlsSignInEndpoint) int {
		return cmp.Or(strings.Compare(a.Host, b.Host), cmp.Compare(a.Port, b.Port))
	})
	return state, nil
}

// The host and port of a tls/<port>/<host> name, false for any other.
func tlsSignInHostPort(name string) (string, int, bool) {
	segments := strings.SplitN(name, "/", 3)
	if len(segments) != 3 || segments[0] != "tls" {
		return "", 0, false
	}
	port, err := strconv.Atoi(segments[1])
	if err != nil {
		return "", 0, false
	}
	return segments[2], port, true
}

// Whether the network's grant for name carries open_routes: an agreed grant that says so. False where no verified state
// is there, the closed reading.
func tlsSignInGrantOpenRoutes(backend tlsSignInBackend, name string) bool {
	host, port, ok := tlsSignInHostPort(name)
	if !ok {
		return false
	}
	names, err := backend.publishedNames(backend.now())
	if err != nil {
		return false
	}
	index := slices.IndexFunc(names, func(published *AclPublishedName) bool {
		return published.Host == host && published.Port == port
	})
	return 0 <= index && names[index].Agreed && names[index].OpenRoutes
}

// Writes name's route table, invite list or both through backend's save, as origin's act: what SetTlsRoutes,
// SetTlsInvites and PublishTlsSignIn's write share. routes and invites are checked already; set says which to write.
// Answers the rules outcome; a device that is no config writer answers TlsSignInRulesNotConfigWriter with no error, and
// whether its member's role is why.
func tlsSaveSignInRules(ctx context.Context, backend tlsSignInBackend, name string, routes []AclTlsRoute, setRoutes bool,
	invites []string, setInvites bool, origin SidecarActOrigin) (*TlsSignInRulesResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	edit := func(source []byte) ([]byte, error) {
		var err error
		if setRoutes {
			if source, err = SetTlsEndpointRoutes(source, name, routes); err != nil {
				return nil, err
			}
		}
		if setInvites {
			if source, err = SetTlsEndpointInvites(source, name, invites); err != nil {
				return nil, err
			}
		}
		return source, nil
	}
	pin, err := backend.saveTlsBlock(ctx, edit, origin)
	switch {
	case errors.Is(err, ErrConfigWriterNotWriter):
		return &TlsSignInRulesResult{Rules: TlsSignInRulesNotConfigWriter, RoleRefused: errors.Is(err, ErrAclPolicyRole)}, nil
	case err != nil:
		return nil, err
	}
	// The answer waits for this device to compile what it saved. The person's next step reads the rules from there: a
	// publish or a re-file asks for open_routes by them, and asked by the table before this one it would open nothing.
	backend.awaitLocal(ctx, tlsSignInRulesCompiled(name, routes, setRoutes, invites, setInvites))
	if pin == nil {
		return &TlsSignInRulesResult{Rules: TlsSignInRulesUnchanged}, nil
	}
	return &TlsSignInRulesResult{Rules: TlsSignInRulesSaved}, nil
}

// Whether a local policy holds the routes and invites given for name, each where it is set: the routes as
// TlsEndpointRules answers them, the invites in any order.
func tlsSignInRulesCompiled(name string, routes []AclTlsRoute, setRoutes bool, invites []string, setInvites bool) func(local *AclLocalPolicy) bool {
	saved := &AclLocalPolicy{Tls: &AclTlsBlock{Endpoints: []AclTlsEndpoint{{Name: name, Routes: routes, Invites: invites}}}}
	want := saved.TlsEndpointRules(name)
	slices.Sort(want.Invites)
	return func(local *AclLocalPolicy) bool {
		rules := local.TlsEndpointRules(name)
		slices.Sort(rules.Invites)
		return (!setRoutes || slices.Equal(rules.Routes, want.Routes)) && (!setInvites || slices.Equal(rules.Invites, want.Invites))
	}
}

// Sets name's route table to routes, as SetTlsRoutes does, through backend.
func tlsSetSignInRoutes(ctx context.Context, backend tlsSignInBackend, name string, routes []TlsSignInRoute, origin SidecarActOrigin) (*TlsSignInRulesResult, error) {
	if origin != SidecarActConfirmed {
		// refused before anything is read (D-CORE-13)
		return nil, ErrSidecarActMode
	}
	canonical, err := tlsSignInEndpointName(name)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseTlsSignInRoutes(routes)
	if err != nil {
		return nil, err
	}
	result, err := tlsSaveSignInRules(ctx, backend, canonical, parsed, true, nil, false, origin)
	if err != nil {
		return nil, err
	}
	if result.Rules != TlsSignInRulesNotConfigWriter && tlsSignInRoutesOpen(parsed) {
		result.GrantNeeded = !tlsSignInGrantOpenRoutes(backend, canonical)
	}
	return result, nil
}

// Sets name's invite list to invites, as SetTlsInvites does, through backend.
func tlsSetSignInInvites(ctx context.Context, backend tlsSignInBackend, name string, invites []string, origin SidecarActOrigin) (*TlsSignInRulesResult, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	canonical, err := tlsSignInEndpointName(name)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseTlsSignInInvites(invites)
	if err != nil {
		return nil, err
	}
	return tlsSaveSignInRules(ctx, backend, canonical, nil, false, parsed, true, origin)
}

// A publish with its sign-in rules, as PublishTlsSignIn runs it, through backend and publish (the Sidecar's
// PublishTls, or a test's).
//
//  1. The rules are checked, and the publish as far as it can be with no state (newTlsPublishPlan), before anything is
//     read or filed: routes only under an audience that signs visitors in on http, invites only under invited, and
//     either only from a confirmed call; and a name this device publishes already is refused, saving nothing.
//  2. open_routes is read from the routes given, or with none from the endpoint's table as this device compiled it,
//     and is false under an audience that signs no visitor in.
//  3. The routes and invites given are saved, the person's act; a device that is no config writer saves nothing and
//     the publish goes on.
//  4. The publish runs, answering the approval it waits on as its id.
func tlsPublishSignIn(ctx context.Context, backend tlsSignInBackend, publish func(context.Context, *TlsPublishSettings) (*TlsPublishResult, error),
	settings *TlsSignInPublishSettings) (*TlsSignInPublishResult, error) {
	if settings == nil || settings.Publish == nil {
		return nil, fmt.Errorf("%w: no settings", ErrTlsPublishInvalid)
	}
	// step 1
	publishSettings := *settings.Publish
	publishSettings.OpenRoutes = false
	plan, err := newTlsPublishPlan(&publishSettings)
	if err != nil {
		return nil, err
	}
	setRoutes, setInvites := settings.Routes != nil, settings.Invites != nil
	var routes []AclTlsRoute
	var invites []string
	if setRoutes {
		if routes, err = ParseTlsSignInRoutes(settings.Routes); err != nil {
			return nil, err
		}
	}
	if setInvites {
		if invites, err = ParseTlsSignInInvites(settings.Invites); err != nil {
			return nil, err
		}
	}
	signsIn := plan.appMode == protocol.AclAppMode_ACL_APP_MODE_HTTP && tlsPublishAudienceSignsIn(plan.audience)
	if setRoutes && !signsIn {
		return nil, fmt.Errorf("%w: routes apply only on an http endpoint whose audience signs visitors in: members, members-device, accounts or invited", ErrTlsSignInRulesInvalid)
	}
	if setInvites && plan.audience != protocol.AclAudience_ACL_AUDIENCE_INVITED {
		return nil, fmt.Errorf("%w: invites are the invited audience's", ErrTlsSignInRulesInvalid)
	}
	if (setRoutes || setInvites) && settings.Origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	if slices.ContainsFunc(backend.publishes(), func(published *TlsPublishResult) bool { return published.Name == plan.name }) {
		// refused before the rules are saved, so a publish refused for its name leaves the config as it was; a live
		// publish's rules are set alone (SetTlsRoutes, SetTlsInvites)
		return nil, ErrTlsPublishPublished
	}

	// step 2
	if signsIn {
		if setRoutes {
			publishSettings.OpenRoutes = tlsSignInRoutesOpen(routes)
		} else {
			publishSettings.OpenRoutes = tlsSignInRoutesOpen(backend.local().TlsEndpointRules(plan.name).Routes)
		}
	}

	// step 3
	result := &TlsSignInPublishResult{}
	if setRoutes || setInvites {
		rules, err := tlsSaveSignInRules(ctx, backend, plan.name, routes, setRoutes, invites, setInvites, settings.Origin)
		if err != nil {
			return nil, err
		}
		result.Rules, result.RoleRefused = rules.Rules, rules.RoleRefused
	}

	// step 4
	published, err := publish(ctx, &publishSettings)
	var pending *ApprovalPendingError
	if errors.As(err, &pending) {
		approvalId := pending.ApprovalId
		result.ApprovalId = &approvalId
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	result.Publish = published
	return result, nil
}

// The Sidecar's parts as the sign-in operations run on them.
type sidecarTlsSignInBackend struct {
	sidecar *Sidecar
	// The network the rules are saved in and the grants read from, which the Sidecar must act on then
	// (ErrTlsSignInWrongNetwork otherwise); nil for whichever it acts on, as on the daemon, whose call resolved the
	// Sidecar hosting its network.
	networkId *Id
}

// See tlsSignInBackend: the newest verified state's rules, refused where that state is another network's than the one
// named.
func (self *sidecarTlsSignInBackend) publishedNames(now time.Time) ([]*AclPublishedName, error) {
	state, err := self.sidecar.configState()
	if err != nil {
		return nil, err
	}
	if self.networkId != nil && state.NetworkId() != *self.networkId {
		return nil, ErrTlsSignInWrongNetwork
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	return acl.PublishedNames(now), nil
}

// See tlsSignInBackend: the config follower's, as the front reads it (tls_publish.go's serve).
func (self *sidecarTlsSignInBackend) local() *AclLocalPolicy {
	if follower := self.sidecar.ConfigFollower(); follower != nil {
		return follower.AclLocal()
	}
	return nil
}

// See tlsSignInBackend.
func (self *sidecarTlsSignInBackend) publishes() []*TlsPublishResult {
	return self.sidecar.TlsPublishes()
}

// See tlsSignInBackend.
func (self *sidecarTlsSignInBackend) ownOther(deviceId Id) bool {
	identity := self.sidecar.currentIdentity()
	state, err := self.sidecar.configState()
	if identity == nil || err != nil || deviceId == identity.SidecarId {
		return false
	}
	memberId, member := configRowMember(state.SidecarRow(identity.SidecarId))
	if !member {
		return false
	}
	if ownerId, untagged := configRowMember(state.SidecarRow(deviceId)); untagged {
		return ownerId == memberId
	}
	sponsorId, sponsored := state.Sponsor(deviceId)
	return sponsored && sponsorId == memberId
}

// See tlsSignInBackend: a confirmed writer runs for the network, and at the newest verified state this device may save the
// policy, whose tls block holds the routes and invites (CheckAclPolicyWriter), what a save checks before it plans. An
// Owner, an Admin and a Network admin set both; an IT admin reads them.
func (self *sidecarTlsSignInBackend) mayEditRules() error {
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	if !ok {
		return ErrConfigWriterNotWriter
	}
	writer := authority.client.aclPolicyWriter()
	state := authority.client.State()
	if writer == nil || state == nil {
		return ErrConfigWriterNotWriter
	}
	return CheckAclPolicyWriter(state, writer.args.SidecarId)
}

// See tlsSignInBackend: Sidecar.SaveTlsBlock's save, in the network named alone where one is.
func (self *sidecarTlsSignInBackend) saveTlsBlock(ctx context.Context, edit func(source []byte) ([]byte, error), origin SidecarActOrigin) (*bridge.AuthPin, error) {
	return self.sidecar.saveTlsBlockIn(ctx, self.networkId, edit, origin)
}

// See tlsSignInBackend: the acl follower's policy as it installs one after another, for RulesCompileTimeout.
func (self *sidecarTlsSignInBackend) awaitLocal(ctx context.Context, until func(local *AclLocalPolicy) bool) {
	var aclFollower *AclFollower
	if follower := self.sidecar.ConfigFollower(); follower != nil {
		aclFollower = follower.AclFollower()
	}
	if aclFollower == nil {
		return
	}
	end := self.sidecar.clock.After(self.sidecar.settings.Tls.RulesCompileTimeout)
	for {
		local, changed := aclFollower.Local()
		if until(local) {
			return
		}
		select {
		case <-changed:
		case <-end:
			return
		case <-ctx.Done():
			return
		}
	}
}

// See tlsSignInBackend.
func (self *sidecarTlsSignInBackend) now() time.Time {
	return self.sidecar.clock.Now()
}

// The network's sign-in state as this device reads it (the file header's state row): what `ur bridge public-tls
// --status` adds to each publish, the daemon's tls.sign_in_state and the apps' BR5 read. Read only.
func (self *Sidecar) TlsSignInState() (*TlsSignInState, error) {
	return tlsSignInStateOf(&sidecarTlsSignInBackend{sidecar: self})
}

// Sets the route table of name, a tls/<port>/<host> name, to routes in networkId, the network whose names the person
// saw, on this device's config writer, as the person's confirmed act alone (D-CORE-13): ErrSidecarActMode for any other
// origin, before anything is read; ErrTlsSignInWrongNetwork, with nothing saved, where this Sidecar acts on another
// network or none before the save, which then goes through networkId's own writer (saveTlsBlockIn). A device that is
// no config writer answers not_config_writer.
func (self *Sidecar) SetTlsRoutes(ctx context.Context, networkId Id, name string, routes []TlsSignInRoute, origin SidecarActOrigin) (*TlsSignInRulesResult, error) {
	return tlsSetSignInRoutes(ctx, &sidecarTlsSignInBackend{sidecar: self, networkId: &networkId}, name, routes, origin)
}

// Sets the invite list of name, a tls/<port>/<host> name, to invites in networkId, as SetTlsRoutes sets its table.
func (self *Sidecar) SetTlsInvites(ctx context.Context, networkId Id, name string, invites []string, origin SidecarActOrigin) (*TlsSignInRulesResult, error) {
	return tlsSetSignInInvites(ctx, &sidecarTlsSignInBackend{sidecar: self, networkId: &networkId}, name, invites, origin)
}

// Publishes as PublishTls does, writing the routes and invites the settings name first, on the person's confirmation
// (the file header's publish row). The approval the publish waits on is the result's ApprovalId, not an error.
func (self *Sidecar) PublishTlsSignIn(ctx context.Context, settings *TlsSignInPublishSettings) (*TlsSignInPublishResult, error) {
	publish, err := self.tlsSignInPublish()
	if err != nil {
		return nil, err
	}
	return tlsPublishSignIn(ctx, &sidecarTlsSignInBackend{sidecar: self}, publish, settings)
}

// The publish a sign-in publish runs: PublishTls, or ErrTlsComponentAbsent at once on a Sidecar that runs no tls
// component, so such a publish saves no rule and is refused as a plain one is, whatever it asks.
func (self *Sidecar) tlsSignInPublish() (func(context.Context, *TlsPublishSettings) (*TlsPublishResult, error), error) {
	if _, err := self.tlsPublisher(); err != nil {
		return nil, err
	}
	return self.PublishTls, nil
}
