//go:build !ios_extension && !sidecar_http

// What a Go app's run reaches of its network: the parts of the Sidecar that the calls' handlers use, or a test's.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Safe for concurrent use.
type goAppNetwork interface {
	goAppConnector
	// the parts that the agents' tools use, for the same checks
	design() harnessDesignNetwork
	// whether a name can be published from here, and by name the person's devices that can
	canListen() bool
	listenDevices() []string
	// why no agent has Go apps on this device, nil where one may
	agentRefusal() error
	// the runs here end when this app closes, as on a phone and in a browser
	endsWithApp() bool
	// for a name tls/<port>/<host>: the whole host, the audiences that the network's rules let this device publish it
	// to, members first, and the longest time that holds for each of them. An error where there is none
	publishChoices(ctx context.Context, name string) (host string, audiences []string, longest time.Duration, err error)
	// Sidecar.PublishTlsListen
	publish(ctx context.Context, settings *TlsPublishSettings, granted func() error) (goAppListener, *TlsPublishResult, error)
	// this device's approvals, which a waiting act watches
	approvals() (HarnessApprovals, error)
	// writes an entry into the record
	record(draft *RecordDraft) error
	// keeps the grant that a publish runs under beside the file's permission for it, false where that was taken back, also
	// where the person gave another for the same name since
	noteGrant(sha256 string, permission *GoAppPermission, grantId []byte) (stands bool, err error)
	// ends a grant of this device's
	endGrant(ctx context.Context, grantId []byte) error
	// has a run join the network as itself, with a sidecar that its file's Delegation admits (go_app_join.go)
	join(ctx context.Context, args *goAppJoinArgs) (goAppMember, error)
	// a repo's files as this device reads and writes them, nil while there is no storage client
	evsRepo(repoId Id) goAppEvsRepo
	// a change of this device's that had to wait for the storage, as its queue has it now, nil for one that it doesn't keep
	evsQueued(queueId Id) (*EvsQueueEntry, error)
	// the person's vault as such a repo, for the files built from folders that are git repositories
	vaultRepo() (goAppEvsRepo, error)
	// whether a mail would wait for a person by the mail's own rules
	mailAsks(ctx context.Context, args *MailSendArgs) (bool, error)
	sendMail(ctx context.Context, args *MailSendArgs) (*MailSendResult, error)
}

// The Sidecar as a Go app's network.
type goAppSidecarNetwork struct {
	sidecar     *Sidecar
	store       goAppStore
	settings    *GoAppSettings
	delegations *goAppDelegations
	inPage      bool
	// the app's own lifetime bounds its runs
	withApp bool
}

var _ goAppNetwork = (*goAppSidecarNetwork)(nil)

// See goAppNetwork: a person's own device has them, untagged under its member and neither ephemeral, an enclave's nor
// admitted by a Delegation, while no admin switched Go apps off. Refused too where the network's settings don't read.
func (self *goAppSidecarNetwork) agentRefusal() error {
	state, err := self.sidecar.verifiedConfigState()
	identity := self.sidecar.currentIdentity()
	if err != nil || state == nil || identity == nil {
		return newGoAppError(GoAppCodeRefused, "this device can't tell whether an agent may have Go apps", err)
	}
	if !state.GoAppsOn() {
		return errGoAppAgentOff
	}
	if row := state.SidecarRow(identity.SidecarId); row == nil || !configRowMemberDevice(row) || configRowEnclave(row) || len(row.GetDelegationId()) != 0 {
		return errGoAppAgentDevice
	}
	return nil
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) design() harnessDesignNetwork {
	return &harnessSidecarNetwork{sidecar: self.sidecar}
}

// See goAppNetwork: a page has nothing that a name could lead to.
func (self *goAppSidecarNetwork) canListen() bool {
	return !self.inPage
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) endsWithApp() bool {
	return self.withApp
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) listenDevices() []string {
	devices, err := self.sidecar.Devices()
	if err != nil {
		return nil
	}
	names := []string{}
	for _, device := range devices {
		if !device.ReadOnly && !device.This && !device.Ephemeral && device.State == MemberDeviceLive && device.Name != "" {
			names = append(names, device.Name)
		}
	}
	return names
}

// The audiences in the order they are offered: the network's people first, and those that reach farther after them.
var goAppAudiences = []string{TlsPublishAudienceMembers, TlsPublishAudienceMembersDevice, TlsPublishAudienceAccounts,
	TlsPublishAudienceInvited, TlsPublishAudienceLink, TlsPublishAudiencePublic}

// See goAppNetwork. Each audience is held to the rules as the approval itself will be.
func (self *goAppSidecarNetwork) publishChoices(ctx context.Context, name string) (string, []string, time.Duration, error) {
	if sidecarEnrolledPageLeg {
		return "", nil, 0, ErrTlsComponentAbsent
	}
	publisher, err := self.sidecar.tlsPublisher()
	if err != nil {
		return "", nil, 0, err
	}
	port, host, _ := strings.Cut(strings.TrimPrefix(name, "tls/"), "/")
	settings := &TlsPublishSettings{Host: host, inProcess: true}
	settings.Port, _ = strconv.Atoi(port)
	plan, serverNames, err := publisher.plan(ctx, settings)
	if err != nil {
		return "", nil, 0, err
	}
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return "", nil, 0, ErrTlsPublishUnavailable
	}
	state := follower.AclEngine().State()
	identity := self.sidecar.Identity()
	if state == nil || identity == nil {
		return "", nil, 0, ErrTlsPublishUnavailable
	}
	now := self.sidecar.clock.Now()
	// a program's name ends by itself: a month at most, also where a person's own may stay until they end it
	bound := time.Duration(aclRequestMaxExpiryMs) * time.Millisecond
	if planLongest := self.sidecar.publishPlanLongest(ctx); planLongest != 0 {
		bound = min(bound, planLongest)
	}
	audiences, longest := []string{}, time.Duration(0)
	for _, audience := range goAppAudiences {
		asked := *plan
		asked.audience, _ = tlsPublishAudienceOf(audience)
		_, held, err := tlsPublishRequestRule(state, identity.SidecarId, &asked, now)
		if errors.Is(err, errTlsPublishAsk) {
			return "", nil, 0, err
		}
		if err != nil {
			continue
		}
		if held = min(held, bound); longest == 0 || held < longest {
			longest = held
		}
		audiences = append(audiences, audience)
	}
	if len(audiences) == 0 {
		return "", nil, 0, ErrAclRequestNoMatch
	}
	return serverNames[0], audiences, longest, nil
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) publish(ctx context.Context, settings *TlsPublishSettings, granted func() error) (goAppListener, *TlsPublishResult, error) {
	listener, result, err := self.sidecar.PublishTlsListen(ctx, settings, granted)
	if err != nil {
		return nil, nil, err
	}
	return listener, result, nil
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) approvals() (HarnessApprovals, error) {
	return newHarnessGateApprovals(self.sidecar)
}

// See goAppNetwork. A secret in a call's input is taken out first.
func (self *goAppSidecarNetwork) record(draft *RecordDraft) error {
	return self.sidecar.recordRedacted(draft)
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) noteGrant(sha256 string, permission *GoAppPermission, grantId []byte) (bool, error) {
	stands := false
	_, err := changeGoAppFile(self.sidecar.ctx, self.store, goAppGrantsPath(sha256), func(grants *GoAppGrants) (bool, error) {
		held := grants.permission(permission.Key)
		if stands = held != nil && held.AtMillis == permission.AtMillis; stands {
			held.GrantId = grantId
		}
		return stands, nil
	})
	return stands, err
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) endGrant(ctx context.Context, grantId []byte) error {
	return self.sidecar.EndTlsPublishGrant(ctx, grantId)
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) evsRepo(repoId Id) goAppEvsRepo {
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil
	}
	return client.Repo(repoId)
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) evsQueued(queueId Id) (*EvsQueueEntry, error) {
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil, ErrSidecarClosed
	}
	entry, ok, err := client.QueueEntry(queueId)
	if err != nil || !ok {
		return nil, err
	}
	return entry, nil
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) vaultRepo() (goAppEvsRepo, error) {
	repo, err := (&goAppVault{sidecar: self.sidecar}).repo()
	if err != nil {
		return nil, err
	}
	return repo, nil
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) mailAsks(ctx context.Context, args *MailSendArgs) (bool, error) {
	client, err := self.sidecar.Mail()
	if err != nil {
		return false, err
	}
	if remote, err := client.remoteFor(ctx); err != nil || remote != nil {
		// a paired device sends it, and may still ask: this Go app's own permission comes first
		return false, err
	}
	plan, err := client.planSend(ctx, args)
	if err != nil {
		return false, err
	}
	outside := plan.outsideRecipients()
	if 0 < len(outside) && client.mailWaits() {
		return false, nil
	}
	if plan.binding.RunTainted == nil || args.Action.RunId != nil && plan.binding.RunTainted(*args.Action.RunId) {
		return true, nil
	}
	return 0 < len(outside) && (!client.ApprovedRecipients().ApprovedAll(ctx, plan.fromAddress, outside) || client.sendTakenBack(ctx, plan, args)), nil
}

// See goAppNetwork.
func (self *goAppSidecarNetwork) sendMail(ctx context.Context, args *MailSendArgs) (*MailSendResult, error) {
	client, err := self.sidecar.Mail()
	if err != nil {
		return nil, err
	}
	return client.Send(ctx, args)
}

var errGoAppAddress = errors.New("go app: a publish without an address")

// The host in a publish's address.
func goAppHostOf(address string) (string, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("%w: %s", errGoAppAddress, address)
	}
	return parsed.Host, nil
}

// The vault's file of what one exact file may do.
func goAppGrantsPath(sha256 string) string {
	return goAppVaultFileDirectory + "/" + sha256
}
