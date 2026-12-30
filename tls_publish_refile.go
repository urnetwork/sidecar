//go:build !sidecar_http && !ios_extension

// BR5's re-file of one live publication (DESIGN-UI.md's BR5; the TLS-SIGNIN plan's T11; the owner's 12-04 decisions,
// .stack/scratch/tls-signin-sdk/br5-refile-decision-draft.txt, and the answers to tls-signin-br5-atomic-refile-action,
// QD-1867, and tls-signin-br5-off-cutover-authority, QD-1868): what SetSignIn runs to change a published name's
// audience, open routes and visitors-pay mode on the device that publishes it.
//
//  1. The name must be one this device publishes now, over http, under one requested grant: a name it does not
//     publish is ErrTlsPublishAbsent (the sdk's not_publisher), and a standing grant, a raw publication or a grant
//     that is not the publication's exact live grant (another effective grant or publisher, an expiry gone, a rule
//     that also reaches something else; AclState.tlsPublishRefilePredecessor) is ErrTlsRefileRefused, filing nothing,
//     and so is a publication of a device that may publish nothing now, suspended with its person say.
//     A re-file asking what the publication already has files nothing either.
//  2. The action is a version-7 publish: the new audience, open routes and visitors-pay mode, the predecessor's grant
//     id and the publication's 16 random bytes, made when it was published (publish_generation), its grant asking the
//     predecessor's expiry, so the approval renews nothing. It passes §5.4's gate as a publish does: with no decision
//     the gate files the request and answers *ApprovalPendingError, and the same call made again after the decision
//     spends it, the action kept as its request was filed (GrantActionKeeper). The listener, its target and the
//     predecessor serve on unchanged while the approval waits, subject to their expiry.
//  3. The decision's GrantActivate activates the successor and retires the predecessor in one fold (acl_grant.go), and
//     the use is done only once this device's engine holds the successor (the grant component's landed effect). The
//     re-file then checks that the engine holds the successor and not the predecessor, and that the publication is
//     still the one it named; a publication unpublished meanwhile retired its predecessor, so the log refused the
//     entry, which comes back as the use's not_done. The front reads its grant per request, so it serves on the
//     successor from the next request on.
//     A person answers the re-file itself where an app gave the name and where the change comes from another device of
//     theirs (tlsNames.asking): no grant that stands, no scheduled run and no classifier answers it for them, and the
//     decision is spent only while the program on the port is the one its request named. With another one there the
//     request is taken back, whether or not it was answered, and the change is asked again for that program.
//  4. Off: where the re-file turns visitors' paying off from ask or required, the front's binds are fenced
//     (TlsFront.FenceChargeBinds), and the result says the endpoint's charges are to end. The caller, who holds the
//     network's credential, which this device's client token is not, makes POST /oauth/endpoint-charges-end for each
//     of the publication's server names and its port, calling again until it answers, and then TlsChargesEnded; only
//     then is Off effective (QD-1868). Until then the publication keeps saying so, here and in the network's sign-in
//     state (TlsSignInEndpoint.ChargesPending), and the same SetSignIn asked again answers the same. Paying turned on
//     again leaves nothing to end.
//
// Nothing here logs a name, a grant or an address (I-7, I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The publication cannot be re-filed: a standing grant, a raw publication, or a grant that is not its exact live grant
// (the file header's step 1), or a requests rule that no longer takes the re-file as it stands.
var ErrTlsRefileRefused = errors.New("tls re-file refused")

// With ErrTlsRefileRefused: the publication ended or was made anew once the re-file's grant stood, which may stand on.
var ErrTlsRefileChanged = errors.New("the publication changed while the re-file ran")

// One re-file as SetSignIn asks it: the name, by host and port, and the sign-in fields it asks.
type TlsRefileSettings struct {
	// <host> and --port as the publish named them; 0 takes 443.
	Host string
	Port int
	// members, members-device, accounts or invited: an audience that signs visitors in, or link or public with
	// visitors paying off and no open routes.
	Audience string
	// off, ask or required. Empty takes off.
	VisitorPays string
	// Some route of the endpoint's table is optional or public.
	OpenRoutes bool
	// The re-file's ApprovalDecision, when the caller holds one. nil lets the gate find a recorded decision.
	Decision *bridge.Signed

	// It came from another device of the person's over a management link, where they confirmed the link as it was opened
	// and not this change (answerNames).
	linked bool
	// As TlsPublishSettings.asksPerson.
	asksPerson bool
	// What the request says beside its action; nil says nothing.
	said *approvalName
}

// What a re-file came to.
type TlsRefileResult struct {
	// The publication as it stands: its grant the successor once the re-file is current.
	Publish *TlsPublishResult
	// The publication's port at the edge.
	Port int
	// The re-file turned visitors' paying off and the endpoint's charges are not ended yet: the caller ends them at api
	// for each of Publish.ServerNames on Port, then calls TlsChargesEnded (the file header's step 4).
	ChargesToEnd bool
}

// What a re-file's action is kept by: the publication and its predecessor, and the sign-in fields it asks.
type tlsRefileActionKey struct {
	name        string
	audience    protocol.AclAudience
	visitorPays protocol.AclVisitorPays
	openRoutes  bool
	predecessor string
	generation  string
}

// The predecessor's expiry and visitors-pay mode at state, as the file header's step 1 reads them, or why it is no
// re-file's predecessor: ErrTlsPublishUnavailable with no state, ErrTlsRefileRefused otherwise.
func tlsRefilePredecessorAt(state *AclState, sidecarId Id, name string, grantId []byte, now time.Time) (int64, protocol.AclVisitorPays, error) {
	if state == nil {
		return 0, 0, fmt.Errorf("%w: no verified config", ErrTlsPublishUnavailable)
	}
	predecessor, err := state.tlsPublishRefilePredecessor(sidecarId, name, grantId, now.UnixMilli())
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", ErrTlsRefileRefused, err)
	}
	// what the log would take from this device is not what it may have now: a suspended person's publishes nothing
	subject := AclSidecarSubject(sidecarId)
	if resolved := state.resolvePublisher(&subject, now.UnixMilli()); resolved.deny != 0 {
		return 0, 0, fmt.Errorf("%w: %w: the publisher is %s", ErrTlsRefileRefused, ErrConfigAuthority, resolved.deny)
	}
	return predecessor.expiresMs, aclPublishVisitorPays(predecessor.row.GetVisitorPays()), nil
}

// Whether state holds successor active at now and predecessor no more.
func tlsRefileCurrentAt(state *AclState, successor []byte, predecessor []byte, now time.Time) bool {
	if state == nil {
		return false
	}
	rule := state.grantRule(successor)
	return rule != nil && rule.activeAt(now.UnixMilli()) && state.grantRule(predecessor) == nil
}

// Whether a visitors-pay mode has visitors pay: ask or required.
func tlsRefileVisitorsPay(visitorPays protocol.AclVisitorPays) bool {
	return visitorPays == protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK || visitorPays == protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
}

// The file header's four steps. *ApprovalPendingError while the request waits for a person: the same call made again
// after the decision carries on from there.
func (self *tlsPublisher) refile(ctx context.Context, settings *TlsRefileSettings) (*TlsRefileResult, error) {
	if settings == nil {
		return nil, fmt.Errorf("%w: no settings", ErrTlsPublishInvalid)
	}
	port := settings.Port
	if port == 0 {
		port = 443
	}
	name, namespace, err := ParseSocketName("tls/" + strconv.Itoa(port) + "/" + settings.Host)
	if err != nil || namespace != SocketNamespaceTls {
		return nil, fmt.Errorf("%w: a host is a label or @, on port 443, 8443, 8883 or 5671", ErrTlsPublishInvalid)
	}
	audience, known := tlsPublishAudienceOf(settings.Audience)
	if !known {
		return nil, fmt.Errorf("%w: an audience is members, members-device, link, public, accounts or invited", ErrTlsPublishInvalid)
	}
	visitorPays, known := tlsPublishVisitorPaysOf(settings.VisitorPays)
	if !known {
		return nil, fmt.Errorf("%w: visitors pay off, ask or required", ErrTlsPublishInvalid)
	}
	http := protocol.AclAppMode_ACL_APP_MODE_HTTP
	if !aclPublishVisitorPaysFits(audience, http, visitorPays) || !aclPublishOpenRoutesFits(audience, http, settings.OpenRoutes) {
		return nil, fmt.Errorf("%w: visitors pay and routes apply only under an audience that signs visitors in", ErrTlsPublishInvalid)
	}
	_, sidecarId, err := self.backend.identity()
	if err != nil {
		return nil, err
	}

	// step 1
	publish := func() *tlsPublish {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if publish := self.publishes[name]; publish != nil && !publish.isOver() {
			return publish
		}
		return nil
	}()
	if publish == nil {
		return nil, ErrTlsPublishAbsent
	}
	result := func() *TlsRefileResult {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		copied := *publish.result
		return &TlsRefileResult{Publish: &copied, Port: port, ChargesToEnd: copied.ChargesToEnd}
	}()
	current := result.Publish
	if current.AppMode != TlsPublishAppModeHttp || len(current.GrantId) == 0 {
		return nil, fmt.Errorf("%w: a raw publication, or one under a standing grant, which the config's rules set", ErrTlsRefileRefused)
	}
	if current.Audience == tlsPublishAudienceWord(audience) && current.VisitorPays == aclVisitorPaysWord(visitorPays) &&
		current.OpenRoutes == settings.OpenRoutes {
		// what the publication has already: nothing to file
		return result, nil
	}
	if self.keeper != nil {
		if err := self.keeper.publishStarting(ctx, name); err != nil {
			return nil, err
		}
	}
	now := self.backend.now()
	host := socketTlsHost(name)
	detail := &SidecarActionDetail{LocalPort: uint32(publish.localAddress.Port()), Alpn: slices.Clone(publish.alpn)}
	key := tlsRefileActionKey{
		name: name, audience: audience, visitorPays: visitorPays, openRoutes: settings.OpenRoutes,
		predecessor: string(current.GrantId), generation: string(publish.generation),
	}
	var stored *StoredCanonicalAction
	expiresMs, predecessorPays, err := self.backend.refilePredecessor(name, current.GrantId, now)
	if err != nil {
		// asked again after its answer was lost (AU4): the kept action's own GrantActivate may have retired the
		// predecessor already, and its grant standing carries the re-file on to step 3
		kept := self.refiles.Kept(key, now)
		if kept == nil {
			return nil, err
		}
		if _, stands := self.backend.priorGrant(kept, detail, nil, nil, now); !stands {
			return nil, err
		}
		stored = kept
		predecessorPays, _ = tlsPublishVisitorPaysOf(current.VisitorPays)
	} else {
		// step 2
		base := &protocol.CanonicalAction{
			Kind:               uint32(SidecarActionPublish),
			Version:            canonicalActionVersionTlsRefile,
			Host:               host,
			Port:               uint32(port),
			Audience:           uint32(audience),
			AppMode:            uint32(http),
			OpenRoutes:         settings.OpenRoutes,
			VisitorPays:        uint32(visitorPays),
			PredecessorGrantId: slices.Clone(current.GrantId),
			PublishGeneration:  slices.Clone(publish.generation),
		}
		request := &AclGrantRequest{
			Subject:    sidecarId,
			GrantDst:   []string{"dns:" + host, "sock:" + name},
			GrantAllow: []string{"publish", "listen"},
			ExpiresMs:  expiresMs,
		}
		fresh, err := self.backend.grantAction(ctx, base, request, now)
		switch {
		case errors.Is(err, ErrAclRequestNoMatch):
			return nil, fmt.Errorf("%w: no requests rule takes the re-file: %w", ErrTlsRefileRefused, err)
		case err != nil:
			return nil, err
		}
		stored = self.refiles.Keep(key, fresh, now, func(kept *StoredCanonicalAction) bool {
			grantId, stands := self.backend.priorGrant(kept, detail, nil, nil, now)
			return grantId != nil && !stands
		})
		if stored.Action.GetExpiresMillis() != expiresMs {
			// the requests rule bounds the grant short of the predecessor's expiry now, which the log would refuse
			return nil, fmt.Errorf("%w: the requests rule no longer gives the publication's expiry", ErrTlsRefileRefused)
		}
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, 0, nil, nil)
	if err != nil {
		return nil, err
	}
	action.Detail = detail
	action.Effect = self.backend.grantEffect(stored)
	action.asksPerson = settings.asksPerson
	if settings.said != nil {
		action.Summary = settings.said.summary()
	}
	var successor []byte
	if settings.asksPerson {
		// asked again after its answer was lost: the grant is their own decision's on this very action, and nobody is
		// asked the same twice
		if grantId, stands := self.backend.priorGrant(stored, detail, nil, nil, now); stands {
			successor = grantId
		}
	}
	if len(successor) == 0 {
		if settings.said != nil {
			asked := self.refileAsked(publish, key)
			if asked.service != "" && asked.service != settings.said.service {
				if err := self.backend.withdraw(ctx, asked.approvalId); err != nil {
					return nil, err
				}
			}
		}
		if err := self.backend.authorize(ctx, action, settings.Decision); err != nil {
			// pending, with the request's id, or refused
			if pending := (*ApprovalPendingError)(nil); settings.said != nil && errors.As(err, &pending) {
				self.refileSaid(publish, key, tlsRefileAsked{approvalId: pending.ApprovalId, service: settings.said.service})
			}
			return nil, err
		}
		if err := tlsPublishOutcomeError(action.Outcome); err != nil {
			if unconfirmed := (*AclGrantUnconfirmedError)(nil); errors.As(err, &unconfirmed) {
				self.remember(name, tlsPublishUnopened{grantId: unconfirmed.GrantId, ended: true})
			}
			return nil, err
		}
	}

	// step 3
	if action.Outcome != nil {
		successor = slices.Clone(action.Outcome.EffectRef)
	}
	if len(successor) == 0 {
		if grantId, stands := self.backend.priorGrant(stored, detail, nil, nil, now); stands {
			successor = grantId
		}
	}
	// until the publication has it, and where the name is closed meanwhile
	self.remember(name, tlsPublishUnopened{grantId: successor, ended: true})
	if len(successor) == 0 || !self.backend.refileCurrent(successor, current.GrantId, self.backend.now()) {
		return nil, fmt.Errorf("%w: the re-file is not current in this device's engine yet: ask again", ErrTlsPublishUnavailable)
	}
	off := !tlsRefileVisitorsPay(visitorPays) && tlsRefileVisitorsPay(predecessorPays)
	result, err = func() (*TlsRefileResult, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.publishes[name] != publish || !bytes.Equal(publish.result.GrantId, current.GrantId) {
			return nil, fmt.Errorf("%w: %w", ErrTlsRefileRefused, ErrTlsRefileChanged)
		}
		publish.result.GrantId = successor
		self.dropWithLock(name, successor)
		publish.result.Audience = tlsPublishAudienceWord(audience)
		publish.result.VisitorPays = aclVisitorPaysWord(visitorPays)
		publish.result.OpenRoutes = settings.OpenRoutes
		publish.result.Expires = tlsPublishExpires(stored.Action.GetExpiresMillis())
		// turned on again, visitors pay as they agreed, and nothing is left to end
		publish.result.ChargesToEnd = (publish.result.ChargesToEnd || off) && !tlsRefileVisitorsPay(visitorPays)
		copied := *publish.result
		return &TlsRefileResult{Publish: &copied, Port: port, ChargesToEnd: copied.ChargesToEnd}, nil
	}()
	if err != nil {
		return nil, err
	}
	self.refiles.Forget(key)
	// The new grant may already be visible to another request. Retire only the previous authority.
	if endpoint, ok := publish.endpoint.(*sidecarTlsPublishEndpoint); ok {
		endpoint.refreshVisitorGrant()
	}
	self.relink(name)
	if self.keeper != nil {
		self.keeper.publishChanged(name)
	}

	// step 4
	if off {
		if fencer, ok := publish.endpoint.(interface{ FenceChargeBinds() }); ok {
			fencer.FenceChargeBinds()
		}
	}
	return result, nil
}

// The newest request of a re-file and the program that it named, empty where it could name none, which binds nothing.
type tlsRefileAsked struct {
	approvalId Id
	service    string
}

// What the newest request of a re-file named, empty for none.
func (self *tlsPublisher) refileAsked(publish *tlsPublish, key tlsRefileActionKey) tlsRefileAsked {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return publish.refileRequests[key]
}

// Keeps what a request named as it was filed. The same request found again says what it said.
func (self *tlsPublisher) refileSaid(publish *tlsPublish, key tlsRefileActionKey, asked tlsRefileAsked) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if publish.refileRequests[key].approvalId == asked.approvalId {
		return
	}
	if publish.refileRequests == nil {
		publish.refileRequests = map[tlsRefileActionKey]tlsRefileAsked{}
	}
	publish.refileRequests[key] = asked
}

// Records that api ended the charges of host on port, 0 for 443, under the publication's grant grantId (the file
// header's step 4). ErrTlsPublishAbsent when this device publishes no such name; a grant that is no longer the
// publication's changes nothing.
func (self *tlsPublisher) chargesEnded(host string, port int, grantId []byte) error {
	if port == 0 {
		port = 443
	}
	name, namespace, err := ParseSocketName("tls/" + strconv.Itoa(port) + "/" + host)
	if err != nil || namespace != SocketNamespaceTls {
		return fmt.Errorf("%w: a host is a label or @, on port 443, 8443, 8883 or 5671", ErrTlsPublishInvalid)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	publish := self.publishes[name]
	if publish == nil {
		return ErrTlsPublishAbsent
	}
	if bytes.Equal(publish.result.GrantId, grantId) {
		publish.result.ChargesToEnd = false
	}
	return nil
}

// At a successful re-file, no previous grant may keep a service key until a later visitor arrives.
func (self *sidecarTlsPublishEndpoint) refreshVisitorGrant() {
	now := self.front.clock.Now()
	grant := self.front.audience.grant(protocol.AclAppMode_ACL_APP_MODE_HTTP, now)
	self.front.tokens.reconcile(tlsVisitorGrant(grant, now), nil, false)
	self.front.wakeUpdates()
}

// The front's charge fence, which BR5's Off cutover moves on (tls_charge_bind.go).
func (self *sidecarTlsPublishEndpoint) FenceChargeBinds() {
	self.front.FenceChargeBinds()
}

// Re-files this device's publish of a name with new sign-in fields (the file header). *ApprovalPendingError while its
// request waits for a person; the same call made again after the decision carries on. ErrTlsPublishAbsent for a name
// this device does not publish, ErrTlsRefileRefused for a publication no re-file takes, ErrTlsComponentAbsent on a
// Sidecar that runs no tls component.
func (self *Sidecar) RefileTls(ctx context.Context, settings *TlsRefileSettings) (*TlsRefileResult, error) {
	publisher, err := self.tlsPublisher()
	if err != nil {
		return nil, err
	}
	asked, err := self.tlsComponent().given.asking(ctx, settings)
	if err != nil {
		return nil, err
	}
	return publisher.refile(ctx, asked)
}

// Records that api ended the visitors' charges at this device's publish of host on port under grantId, once POST
// /oauth/endpoint-charges-end answered for each of its server names (the file header's step 4).
func (self *Sidecar) TlsChargesEnded(host string, port int, grantId []byte) error {
	publisher, err := self.tlsPublisher()
	if err != nil {
		return err
	}
	return publisher.chargesEnded(host, port, grantId)
}
