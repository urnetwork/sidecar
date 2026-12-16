//go:build !ios_extension

// §15.5's and §15.6's mail indexers (R-MAIL-8, D-MAIL-15, I-4, FS-82; owner decisions 58, 150, 634; MAIL-M7-25): the
// receivers an IndexerSet designates for mail (§7.9), which a network receives reliably through, and the reader's
// alarm on mail another receiver took.
//
//	designated  each IndexerSet that holds and whose subject serves (ConfigState.Indexers), its sealed services opened
//	            by the caller's MailIndexerServices and naming mail. The component's opens them with the config repo's
//	            keys its GkmClient holds, under the network id and the nonce the designation's row carries, so a
//	            designation folded past its entry opens as one still in the tail (mailIndexerServicesOver). A
//	            designation whose services do not open leaves the list unknown, never shorter: a reader that cannot
//	            open one cannot tell who is not designated, so it neither gates nor alarms on the list. The
//	            designations grant no key, read or grant: a receiver still holds only its listen and deposits to the
//	            drop key (§15.4)
//	covers      a network-scope designation covers the network's mail, a member-scope one its member's (§15.6: "in a
//	            personal network or a member scope"), and in a personal network, whose one member is everyone, a
//	            designation at either scope covers all of it
//	eligible    under team_mail: indexers a tagged device, a tag:mail one, registers a receiver's listener only once a
//	            network-scope designation names it for mail. That is its own choice: nothing server side refuses it,
//	            since services is sealed, and designations never gate the receive path for anyone else. An untagged
//	            device, and every device under another mode, receives as policy grants its listen. A tagged device
//	            that cannot tell its mode or its designation registers none
//	alarm       under team_mail: indexers, with the network's mail indexers known and at least one standing, internet
//	            mail whose receiver is none of them raises mail_receiver_alarm on every reader (reading 8), and so
//	            does a member scope's deposit from a receiver that is no consented device of that member. With none
//	            designated, any online receiver takes mail and nothing alarms (§15.6)
//	community   on Community (owner decision 816), internet mail a sidecar other than its store's holder received
//	            raises not_holder, and as mail arrives a reader lists smtp/25/mx, at most once a RelistInterval, raising
//	            listed for each device past one of the network listed there (D-MAIL-17; mail_receiver_community.go)
//
// The alarm names the receiver and the repo, never an address (I-13). On every leg but the extension's.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Opens a designation's sealed services with the config generation's key, as ConfigState.SearchIndexersFor's argument
// does; false where it cannot.
type MailIndexerServices func(indexer ConfigIndexer) ([]protocol.IndexerService, bool)

// The designations' services as this device opens them (ConfigIndexer.OpenServices; owner decision 634): with the
// config repo's key of the generation each seal names, which gkm gives (RepoKey) for the config repo config's state
// names, each ask bounded by keyTimeout within ctx. A designation whose key does not come, and every designation while
// config holds no state, reads unknown (the file header's designated row). Nil without gkm or config, opening none.
// Safe for concurrent use where gkm and config are.
func mailIndexerServicesOver(ctx context.Context, gkm GkmClient, config func() (*ConfigState, error), keyTimeout time.Duration) MailIndexerServices {
	if gkm == nil || config == nil {
		return nil
	}
	return ConfigIndexerServicesOpener(func(generation uint64) *EvsRepoKey {
		state, err := config()
		if err != nil || state == nil {
			return nil
		}
		configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
		if err != nil {
			return nil
		}
		keyCtx, cancel := context.WithTimeout(ctx, keyTimeout)
		defer cancel()
		key, err := gkm.RepoKey(keyCtx, configRepoId, generation)
		if err != nil {
			return nil
		}
		return key
	})
}

// One mail indexer: a designation naming mail.
type MailDesignatedReceiver struct {
	SidecarId Id
	Scope     protocol.IndexerScope
	// The subject's member, whose mail a member-scope designation covers; zero for a tagged subject.
	MemberId Id
}

// The mail indexers state designates (the file header's designated row), by subject then scope. known is false where a
// designation stands whose services do not open, nil services opening none.
func MailDesignatedReceivers(state *ConfigState, services MailIndexerServices) (receivers []MailDesignatedReceiver, known bool) {
	receivers = []MailDesignatedReceiver{}
	if state == nil {
		return receivers, false
	}
	known = true
	for _, indexer := range state.Indexers() {
		if services == nil {
			return []MailDesignatedReceiver{}, false
		}
		offered, opened := services(indexer)
		if !opened {
			known = false
			continue
		}
		if !slices.Contains(offered, protocol.IndexerService_INDEXER_SERVICE_MAIL) {
			continue
		}
		receiver := MailDesignatedReceiver{SidecarId: indexer.SidecarId, Scope: indexer.Scope}
		if row, ok := state.sidecars[indexer.SidecarId]; ok {
			if memberId, untagged := configRowMember(row); untagged {
				receiver.MemberId = memberId
			}
		}
		receivers = append(receivers, receiver)
	}
	return receivers, known
}

// Whether a network holds one member: a personal network (DESIGN-DETAILS 7.2.2's E5 reading).
func mailPersonalNetwork(state *ConfigState) bool {
	return len(state.members) == 1
}

// The network's team_mail, and whether this reader could open the head that holds it.
func mailTeamMailMode(state *ConfigState) (protocol.TeamMailMode, bool) {
	settings, known := state.HeadSettings()
	if !known {
		return protocol.TeamMailMode_TEAM_MAIL_MODE_UNSPECIFIED, false
	}
	return settings.GetTeamMail(), true
}

// The receivers whose designations cover memberId's mail (the file header's covers row).
func mailDesignatedFor(state *ConfigState, receivers []MailDesignatedReceiver, memberId Id) []Id {
	personal := mailPersonalNetwork(state)
	covering := []Id{}
	for _, receiver := range receivers {
		covers := receiver.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK || personal ||
			(receiver.Scope == protocol.IndexerScope_INDEXER_SCOPE_MEMBER && receiver.MemberId == memberId && memberId != (Id{}))
		if covers && !slices.Contains(covering, receiver.SidecarId) {
			covering = append(covering, receiver.SidecarId)
		}
	}
	return covering
}

// The network's own mail indexers, those that see its mail in transit and that members' devices list (§15.5): the
// network-scope designations, or in a personal network every designation.
func mailNetworkIndexers(state *ConfigState, receivers []MailDesignatedReceiver) []Id {
	personal := mailPersonalNetwork(state)
	indexers := []Id{}
	for _, receiver := range receivers {
		if (receiver.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK || personal) && !slices.Contains(indexers, receiver.SidecarId) {
			indexers = append(indexers, receiver.SidecarId)
		}
	}
	return indexers
}

// Whether sidecarId registers a receiver's listener by its own choice (the file header's eligible row). Policy's grant
// of the listen is asked beside this, never instead.
func MailReceiverEligible(state *ConfigState, sidecarId Id, services MailIndexerServices) bool {
	if state == nil {
		return false
	}
	row, ok := state.sidecars[sidecarId]
	if !ok {
		return false
	}
	if _, untagged := configRowMember(row); untagged {
		return true
	}
	mode, known := mailTeamMailMode(state)
	if !known {
		// a tagged device that cannot tell its mode registers none
		return false
	}
	if mode != protocol.TeamMailMode_TEAM_MAIL_MODE_INDEXERS {
		return true
	}
	receivers, _ := MailDesignatedReceivers(state, services)
	// a designation of this device that opened and names mail; one that did not open designates nothing here
	return slices.Contains(mailNetworkIndexers(state, receivers), sidecarId)
}

// Why internet mail receiverId took raises an alarm on a reader at state, "" for none (the file header's alarm row).
func MailUndesignatedReceiver(state *ConfigState, receiverId Id, services MailIndexerServices) SidecarMailReceiverAlarm {
	if state == nil {
		return ""
	}
	if mode, known := mailTeamMailMode(state); !known || mode != protocol.TeamMailMode_TEAM_MAIL_MODE_INDEXERS {
		return ""
	}
	receivers, known := MailDesignatedReceivers(state, services)
	if !known {
		return ""
	}
	indexers := mailNetworkIndexers(state, receivers)
	if len(indexers) == 0 || slices.Contains(indexers, receiverId) {
		return ""
	}
	return SidecarMailReceiverAlarmUndesignated
}

// Why a member scope's deposit receiverId made raises an alarm (reading 8), "" for none: only that member's consented
// devices may receive its scope's mail (§15.5; owner decision 126).
func MailScopeReceiver(acl *AclState, scopeMemberId Id, receiverId Id) SidecarMailReceiverAlarm {
	if acl != nil && scopeMemberId != (Id{}) && acl.ConsentedFor(receiverId, scopeMemberId) {
		return ""
	}
	return SidecarMailReceiverAlarmScope
}

// Whether a mail indexer covers sidecarId's member's mail at state, as MailBinding.MailIndexer answers it:
// errMailIndexerServicesSealed where none covers and a designation stands whose services do not open, so who covers
// cannot be told.
func mailIndexerCovers(state *ConfigState, sidecarId Id, services MailIndexerServices) (bool, error) {
	memberId := Id{}
	if row, ok := state.sidecars[sidecarId]; ok {
		if rowMemberId, untagged := configRowMember(row); untagged {
			memberId = rowMemberId
		}
	}
	receivers, known := MailDesignatedReceivers(state, services)
	if 0 < len(mailDesignatedFor(state, receivers, memberId)) {
		return true, nil
	}
	if !known {
		return false, errMailIndexerServicesSealed
	}
	return false, nil
}

// Whether a standing designation serves mail cannot be told here: its services did not open, the config key of the
// generation they are sealed to not held, or the seal refusing the network and nonce its row carries.
var errMailIndexerServicesSealed = errors.New("mail: an indexer's services are sealed")

// A reader's re-list of smtp/25/mx on Community (mail_receiver_community.go), on the legs that list; nil elsewhere.
var mailCommunityReaderRelist func(client *MailClient)

// Raises mail_receiver_alarm on the bound Sidecar, and logs its ids, never an address (I-13).
func (self *MailClient) raiseReceiverAlarm(reason SidecarMailReceiverAlarm, sidecarId Id, repoId Id) {
	binding := func() *MailBinding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.binding
	}()
	self.log.Warningf("[mail]%s %s: %s on %s", SidecarEventMailReceiverAlarm, reason, sidecarId, repoId)
	if binding != nil && binding.Event != nil {
		binding.Event(SidecarEvent{Kind: SidecarEventMailReceiverAlarm, SidecarId: &sidecarId, RepoId: &repoId, MailReceiverAlarm: reason})
	}
}

// The alarm a reader raises over one message its ingest wrote (the file header's alarm row): internet mail an
// undesignated receiver took, or a member scope's deposit from a receiver that is no consented device of the scope's
// member, the member read through the binding's MailScopeSource (mail_scope.go). A scope the source does not list,
// and every scope while no source can tell its member, alarms: no state carries TeamScopeRow yet, so in production
// none is expected, and a scope's route waits on the same source server side.
func (self *MailClient) judgeReceiver(binding *MailBinding, message *MailMessage) {
	if binding == nil || message == nil || !message.ReceiverDeposit {
		return
	}
	if storage := self.storageState(); mailCommunityStorage(storage) {
		// the one receiver is the holder of the store the mailbox is in (D-MAIL-17): a holder not known yet alarms on
		// nothing, since it cannot tell
		if storage.HolderId != nil && message.DepositorId != *storage.HolderId {
			self.raiseReceiverAlarm(SidecarMailReceiverAlarmNotHolder, message.DepositorId, message.RepoId)
		}
		if mailCommunityReaderRelist != nil {
			mailCommunityReaderRelist(self)
		}
	}
	if label, scoped := mailSniScope(self.networkRow().Root, message.Sni); scoped {
		var acl *AclState
		if binding.Engine != nil {
			acl = binding.Engine.State()
		}
		memberId := Id{}
		if scope, ok := mailScopeOf(binding.Scopes, acl, label); ok {
			memberId = scope.MemberId
		}
		if reason := MailScopeReceiver(acl, memberId, message.DepositorId); reason != "" {
			self.raiseReceiverAlarm(reason, message.DepositorId, message.RepoId)
		}
		return
	}
	if binding.Config == nil {
		return
	}
	state, err := binding.Config()
	if err != nil {
		return
	}
	if reason := MailUndesignatedReceiver(state, message.DepositorId, binding.IndexerServices); reason != "" {
		self.raiseReceiverAlarm(reason, message.DepositorId, message.RepoId)
	}
}

// The scope an SNI's mail host names under root, mx.<scope>.<net>.<root>, and whether it names one: false for the
// network's own mx.<net>.<root>, a custom host and anything else.
func mailSniScope(root string, sni string) (string, bool) {
	root = strings.TrimSuffix(dnsAsciiLower(root), ".")
	sni = strings.TrimSuffix(dnsAsciiLower(sni), ".")
	if root == "" {
		return "", false
	}
	host, ok := strings.CutSuffix(sni, "."+root)
	if !ok {
		return "", false
	}
	labels := strings.Split(host, ".")
	if len(labels) != 3 || labels[0] != "mx" || labels[1] == "" {
		return "", false
	}
	return labels[1], true
}
