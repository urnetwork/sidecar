//go:build !sidecar_http && !ios_extension

// §15.9's burners on a device (R-MAIL-6, R-MAIL-7, R-MAIL-11, D-MAIL-7, I-8, I-14, R-CTX-25; MAIL-M8-01): a burner is
// <name>@<blabel>.<net>.<root> under the network's wildcard MX, so a receive-only burner has no record, key or server
// state of its own until it burns: only its burner/<h>/<blabel> record in mailcfg, which receivers resolve (D-MAIL-7).
//
//	create   CreateBurner(site) is an I-8 outward action: mailcfg writes the record only once Authorize passes,
//	         created only if absent and carrying the use's effect_key, whose DRBG draws the label
//	         (mail_burner_labels.go), so a retry or a restart's Lookup finds its own burner and burns no second label
//	         (MailConfig.CreateBurnerRecord). <name> is the site's name, its registrable domain's first label, else
//	         "mail"; any local part reaches the label (§15.9). The action names the site itself beside it, since two
//	         sites may share a name and the gate answers an action done before by that use's outcome. Then a vault
//	         entry for the site, at an id the label names, so a retry finds the entry it made
//	         (MailVault.PutVaultEntry) and leaves it as it stands, since it may hold a login by then; only the owner's
//	         consented devices write one, and a burner another device creates has none
//	limits   with no server burner state, mail_burners_active and mail_burner_creates_per_day apply here, from GET
//	         /sidecar/limits (§20.4), over the network's burner records: those not burned, and those created within
//	         BurnerSettings.CreatesWindow. A device that holds the mail repos itself and is offline at a sign-up is
//	         held to the answer its core kept last, so the label is drawn at once in its own store. Both are limits of
//	         the plan, so where none was ever read they refuse nothing: a person within their plan goes on while api is
//	         away (owner decision 1496). -1 is none, as both read while the answer's enforced is false (§20.5; owner
//	         decision 520)
//	copy     before this member's first burner, CreateBurner answers §15.9's foreground-only copy while coverage is
//	         foreground-only or none (mail_coverage.go). It never refuses for coverage (owner decision 12)
//	burn     local, with no approval (owner decision 32): the record's next version marks the label burned, so
//	         receivers answer 550 5.1.1 from its hint on and the label is never reissued, and its vault entries read
//	         burned. Then DNS refuses the label's mail for good, so it bounces with every device off
//	         (mail_burner_bounce.go), and a replying burner's selector retires (MAIL-M9-03). Pause answers 550 too,
//	         reversibly, and changes neither DNS nor the server. The receiver's listener and certificate are shared
//	never    a burner is linkable through <net>, and an alias names the network (R-MAIL-7): an address here is spelled
//	         under the network's label, never its alias, and product copy says the rest
//	remote   on a Community device whose store holds no mail repos (mail_remote.go's place; D-MAIL-19, D-SDK-41;
//	         STORAGE-814.md T63), the burners are the receiver's: a device paired with it makes, burns, pauses and
//	         lists them through it, its burner written into the receiver's island's mailcfg and its vault entry into
//	         the receiver's vault, and an unpaired one answers MAIL_ON_RECEIVER, making none. A creation runs through
//	         this device's own gate as alias_create, as it does where the mail is local, its effect burner_create
//	         carrying the use's effect key, under which the receiver's mailcfg draws the label, so a retry or a
//	         restart's reconcile finds the burner its use made (the receiver's lookup draws the key's labels). Every
//	         act is never queued: the receiver away answers EVS_HOLDER_OFFLINE naming it, nothing reserved
//
// Nothing here logs an address, a label or a site (I-13). Off the page Worker's leg, which writes no mailcfg.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/fill"
	"github.com/urnetwork/sidecar/protocol"
)

// GET /sidecar/limits' burner keys (§20.4).
const (
	mailLimitBurnersActive        = "mail_burners_active"
	mailLimitBurnerCreatesPerDay  = "mail_burner_creates_per_day"
	mailBurnerDefaultLocalPart    = "mail"
	mailBurnerLimitUnboundedValue = -1
)

var (
	// What CreateBurner, Burn or PauseBurner was given is out of shape: no site, or no burner's address or label.
	// Names no site or address.
	ErrMailBurnerInvalid = errors.New("mail burner: invalid")
	// A local burner limit refused the creation: the network is at mail_burners_active or
	// mail_burner_creates_per_day. errors.As finds *MailBurnerLimitError naming which.
	ErrMailBurnerLimit = errors.New("mail burner: at a limit")
	// The burner was made but its vault entry was not written: the answer still names the burner, and Burn or the
	// vault takes it from there.
	ErrMailBurnerNoVaultEntry = errors.New("mail burner: made, but its vault entry was not written")
)

// Which local limit refused a creation.
type MailBurnerLimitError struct {
	// The limit's key: mail_burners_active or mail_burner_creates_per_day.
	Limit string
	// Its value and the count it was held against.
	Value int64
	Count int
}

// Names the limit, never a label.
func (self *MailBurnerLimitError) Error() string {
	return fmt.Sprintf("%s: %s %d, at %d", ErrMailBurnerLimit, self.Limit, self.Value, self.Count)
}

// ErrMailBurnerLimit, which every limit refusal is.
func (self *MailBurnerLimitError) Unwrap() error {
	return ErrMailBurnerLimit
}

// What CreateBurner makes.
type MailBurnerCreateArgs struct {
	// The site the burner is for: a host name or URL, which its vault entry titles and lists.
	Site string
	// Made ahead for this device, and for no site: Site is not read, and no vault entry is written
	// (mail_burner_spare.go).
	Spare bool
	// What the outward action carries to the gate (I-8).
	Action MailConfigActionArgs
}

// What CreateBurner made.
type MailBurnerCreated struct {
	// <name>@<blabel>.<net>.<root>.
	Address string
	Label   string
	// The vault entry for its site; zero where none was written.
	EntryId Id
	// §15.9's foreground-only copy for this member's first burner while coverage is foreground-only or none, else
	// empty. It never stopped the burner (owner decision 12).
	CoverageCopy string
	Info         *MailBurnerInfo
}

// Makes a burner for args.Site (see the file header's create, limits and copy rows). An outward action, which may
// answer *ApprovalPendingError. ErrMailBurnerNoVaultEntry comes with a non-nil answer: the burner stands.
func (self *MailClient) CreateBurner(ctx context.Context, args *MailBurnerCreateArgs) (*MailBurnerCreated, error) {
	settings := self.burnerSettings()
	if args == nil {
		return nil, fmt.Errorf("%w: no site", ErrMailBurnerInvalid)
	}
	site := strings.TrimSpace(args.Site)
	if args.Spare {
		site = mailBurnerSpareSite
	}
	if site == "" || settings.SiteMaxByteCount < len(site) || !utf8.ValidString(site) || strings.ContainsAny(site, "\x00\r\n") {
		return nil, fmt.Errorf("%w: a site out of shape", ErrMailBurnerInvalid)
	}
	if err := self.awaitSeat(ctx, mailSeatMailbox); err != nil {
		return nil, err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.createBurner(ctx, site, args.Spare, args.Action)
	}
	binding, _, err := self.bound()
	if err != nil {
		return nil, err
	}
	if binding.Api == nil {
		return nil, fmt.Errorf("%w: no api to read the burner limits through", ErrMailUnbound)
	}
	row := self.networkRow()
	if binding.Network != nil {
		row = binding.Network()
	}
	if row.Root == "" || row.Label == "" {
		return nil, ErrMailConfigNoZone
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	burners, err := config.Burners()
	if err != nil {
		return nil, err
	}
	if err := self.checkBurnerLimits(ctx, binding, burners, settings, args.Spare); err != nil {
		return nil, err
	}
	firstBurner := true
	for _, burner := range burners {
		if burner.MailboxRepoId == mailboxId && burner.SpareOf == (Id{}) {
			firstBurner = false
			break
		}
	}
	coverageCopy := ""
	if firstBurner && !args.Spare {
		coverage, err := self.ReceiverCoverage(ctx)
		if err != nil {
			coverage = MailCoverageNone
		}
		coverageCopy = MailCoverageCopy(coverage)
	}

	localPart := mailBurnerLocalPart(site)
	info, err := config.CreateBurnerRecord(ctx, &MailCreateBurnerArgs{Alias: localPart, Site: mailBurnerSite(site), MailboxRepoId: mailboxId, SpareOf: self.spareOwner(ctx, args.Spare), Action: args.Action})
	if err != nil {
		return nil, err
	}
	if info.State == protocol.MailBurnerState_MAIL_BURNER_BURNED {
		// the use's burner was made and burned since: a use makes one burner, and a burned one is no answer
		return nil, ErrMailConfigBurned
	}
	zone := MailZone{Root: strings.TrimSuffix(dnsAsciiLower(row.Root), "."), Net: dnsAsciiLower(row.Label)}
	created := &MailBurnerCreated{
		Address:      localPart + "@" + info.Label + "." + zone.Domain(),
		Label:        info.Label,
		CoverageCopy: coverageCopy,
		Info:         info,
	}
	if args.Spare {
		return created, nil
	}
	entryId := mailBurnerVaultEntryId(info.Label)
	// the entry an earlier run made may hold a login by now, which a bare one written over it would lose
	_, err = self.VaultEntry(ctx, entryId)
	if errors.Is(err, ErrMailVaultEntryAbsent) {
		_, err = self.PutVaultEntry(ctx, &protocol.VaultEntry{
			EntryId: entryId.Bytes(), Address: created.Address, Title: site, Urls: []string{site}, State: protocol.VaultEntryState_VAULT_ENTRY_LIVE,
		})
	}
	if err != nil {
		return created, fmt.Errorf("%w: %w", ErrMailBurnerNoVaultEntry, err)
	}
	created.EntryId = entryId
	return created, nil
}

// Holds a creation to the network's local burner limits (the file header's limits row). A category is never refused for the
// addresses that wait for a site: they count to the next of their own kind, and as a category once a site has them.
func (self *MailClient) checkBurnerLimits(ctx context.Context, binding *MailBinding, burners []*MailBurnerInfo, settings *MailBurnerSettings, spare bool) error {
	limits, err := binding.Api.Limits(ctx)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		kept, ok := (*QuotaLimits)(nil), false
		if binding.KeptLimits != nil {
			kept, ok = binding.KeptLimits()
		}
		if !ok || kept == nil {
			// limits of the plan that were never read stop nobody
			return nil
		}
		limits = kept
	}
	active := 0
	createdRecently := 0
	windowStartMillis := self.clock.Now().Add(-settings.CreatesWindow).UnixMilli()
	for _, burner := range burners {
		if !spare && burner.SpareOf != (Id{}) {
			continue
		}
		if burner.State != protocol.MailBurnerState_MAIL_BURNER_BURNED {
			active += 1
		}
		if windowStartMillis <= int64(burner.CreatedMillis) {
			createdRecently += 1
		}
	}
	for _, limit := range []struct {
		key   string
		count int
	}{{key: mailLimitBurnersActive, count: active}, {key: mailLimitBurnerCreatesPerDay, count: createdRecently}} {
		// none while the limits are dark, and for a key the answer lacks
		value := quotaLocalPlanLimit(limits, limit.key)
		switch {
		case value == mailBurnerLimitUnboundedValue:
		case value <= 0 || value <= int64(limit.count):
			return &MailBurnerLimitError{Limit: limit.key, Value: value, Count: limit.count}
		}
	}
	return nil
}

// The vault entry id of a burner's site entry: SHA-256's first 16 bytes over the label, so a retry writes the entry
// its first run made.
func mailBurnerVaultEntryId(label string) Id {
	return Id(fill.LabelId(label))
}

// The site a burner is for, as its approval names it: site's registrable domain, else its host as given. Two pages of
// one site are one site here, and two sites that share their first label are two.
func mailBurnerSite(site string) string {
	host := site
	if parsed, err := url.Parse(site); err == nil && parsed.Host != "" {
		host = parsed.Host
	} else if parsed, err := url.Parse("https://" + site); err == nil && parsed.Host != "" {
		host = parsed.Host
	}
	host = strings.TrimSuffix(dnsAsciiLower(host), ".")
	if index := strings.LastIndex(host, ":"); 0 <= index && !strings.Contains(host[index:], "]") {
		host = host[:index]
	}
	if registrable, ok := mailRegistrableDomain(host); ok {
		return registrable
	}
	return cmp.Or(host, site)
}

// The local part a burner for site takes: the first label of its host's registrable domain, letters and digits
// only, else mail.
func mailBurnerLocalPart(site string) string {
	name := mailBurnerSite(site)
	if label, _, ok := strings.Cut(name, "."); ok {
		name = label
	}
	cleaned := strings.Builder{}
	for _, character := range name {
		if ('a' <= character && character <= 'z') || ('0' <= character && character <= '9') {
			cleaned.WriteRune(character)
		}
	}
	localPart := cleaned.String()
	if mailLocalPartMaxByteCount < len(localPart) {
		localPart = localPart[:mailLocalPartMaxByteCount]
	}
	if ValidateNewMailLocalPart(localPart) != nil {
		return mailBurnerDefaultLocalPart
	}
	return localPart
}

// The label of a burner named by its address or by its label alone.
func (self *MailClient) burnerLabelOf(addressOrLabel string) (string, error) {
	addressOrLabel = dnsAsciiLower(strings.TrimSpace(addressOrLabel))
	if !strings.Contains(addressOrLabel, "@") {
		if _, err := MailBurnerPath(addressOrLabel); err != nil {
			return "", fmt.Errorf("%w: no burner label", ErrMailBurnerInvalid)
		}
		return addressOrLabel, nil
	}
	row := self.networkRow()
	if binding, _, err := self.bound(); err == nil && binding.Network != nil {
		row = binding.Network()
	}
	recipient, err := ParseMailRecipient(row.Root, addressOrLabel)
	if err != nil || recipient.Kind != MailAddressKindBurner || !recipient.Zone.OfNetwork(row) {
		return "", fmt.Errorf("%w: no burner of this network", ErrMailBurnerInvalid)
	}
	return recipient.BurnerLabel, nil
}

// Burns a burner, named by its address or label (the file header's burn row): local, with no approval, and for
// good. Its vault entries read burned; one this device may not write is left as it was. A replying burner's
// selectors on this device retire (mail_burner_reply.go); one that does not retire now is logged, naming no label,
// and the component's next pass retires it.
func (self *MailClient) Burn(ctx context.Context, addressOrLabel string) error {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return err
	}
	label, err := self.burnerLabelOf(addressOrLabel)
	if err != nil {
		return err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return err
		}
		return remote.burnerAct(ctx, MailRemoteCallBurn, &mailRemoteBurnerRequest{Burner: label})
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return err
	}
	if err := config.SetBurnerState(ctx, label, protocol.MailBurnerState_MAIL_BURNER_BURNED); err != nil {
		return err
	}
	if err := self.retireBurnerSelectors(ctx, label); err != nil {
		self.log.Warningf("[mail]a burned label's selectors did not retire yet: %v", err)
	}
	err = self.burnVaultEntries(ctx, label)
	self.bounceBurned(ctx, label)
	return err
}

// Marks burned each vault entry of an address at label, in Trash too. A device that may not read the vault leaves them.
func (self *MailClient) burnVaultEntries(ctx context.Context, label string) error {
	entries, err := self.VaultEntries(ctx)
	if errors.Is(err, ErrMailVaultNotConsented) || errors.Is(err, ErrMailNoMailbox) {
		return nil
	}
	if err != nil {
		return err
	}
	row := self.networkRow()
	if binding, _, err := self.bound(); err == nil && binding.Network != nil {
		row = binding.Network()
	}
	burns := func(entry *protocol.VaultEntry) bool {
		recipient, err := ParseMailRecipient(row.Root, entry.GetAddress())
		return err == nil && recipient.Kind == MailAddressKindBurner && recipient.BurnerLabel == label &&
			entry.GetState() != protocol.VaultEntryState_VAULT_ENTRY_BURNED
	}
	for _, entry := range entries {
		if !burns(entry) {
			continue
		}
		burned := proto.Clone(entry).(*protocol.VaultEntry)
		burned.State = protocol.VaultEntryState_VAULT_ENTRY_BURNED
		// one that went to Trash meanwhile is marked there
		if _, err := self.PutVaultEntry(ctx, burned); err != nil && !errors.Is(err, errMailVaultEntryTrashed) {
			return err
		}
	}
	vault, err := self.Vault()
	if err != nil {
		return err
	}
	return vault.burnTrashed(ctx, burns)
}

// Pauses a burner, or resumes it with paused false (the file header's burn row): receivers answer a paused label as
// a burned one, until it is resumed.
func (self *MailClient) PauseBurner(ctx context.Context, addressOrLabel string, paused bool) error {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return err
	}
	label, err := self.burnerLabelOf(addressOrLabel)
	if err != nil {
		return err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return err
		}
		return remote.burnerAct(ctx, MailRemoteCallBurnerPause, &mailRemoteBurnerRequest{Burner: label, Paused: paused})
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return err
	}
	state := protocol.MailBurnerState_MAIL_BURNER_LIVE
	if paused {
		state = protocol.MailBurnerState_MAIL_BURNER_PAUSED
	}
	return config.SetBurnerState(ctx, label, state)
}

// This member's burners, burned and paused ones included, by label (`ur burner ls`, the apps).
func (self *MailClient) Burners(ctx context.Context) ([]*MailBurnerInfo, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.burners(ctx)
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	burners, err := config.Burners()
	if err != nil {
		return nil, err
	}
	mine := []*MailBurnerInfo{}
	for _, burner := range burners {
		if burner.MailboxRepoId == mailboxId && burner.SpareOf == (Id{}) {
			mine = append(mine, burner)
		}
	}
	return mine, nil
}

// A burner's creation's effect on a paired device's gate (the file header's remote row): burner_create carrying the
// use's effect key, whose answer is the receiver's effect reference.
type mailRemoteBurnerEffect struct {
	call  *mailRemoteCall
	site  string
	spare bool
	// the receiver's answer, kept for the caller; nil where the gate found the use's outcome recorded
	created *mailRemoteBurnerCreated
}

// See SidecarEffect. A refusal that proves nothing was made answers ErrSidecarEffectNotDone, wrapped: the receiver's
// burner limit among them, read as ErrMailBurnerLimit. The receiver away leaves the use uncertain, and a retry under
// the same key draws the same labels, so it makes no second burner.
func (self *mailRemoteBurnerEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if len(effectKey) == 0 {
		// a standing grant's use, which keeps no key of the gate's: the receiver takes no act without one
		effectKey = mailSendStandingEffectKey()
	}
	reply, err := self.call.act(ctx, MailRemoteCallBurnerCreate, &mailRemoteBurnerCreateRequest{Site: self.site, Spare: self.spare, EffectKey: effectKey})
	if err != nil {
		switch {
		case errors.Is(err, errMailRemoteBurnerLimit):
			return nil, fmt.Errorf("%w: %w: %w", ErrSidecarEffectNotDone, ErrMailBurnerLimit, err)
		case errors.Is(err, ErrMailClientInvalid), errors.Is(err, ErrMailConfigAddressTaken), errors.Is(err, ErrMailConfigNoGrant),
			errors.Is(err, ErrMailOnReceiver):
			return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
		}
		return nil, err
	}
	wire := &mailRemoteBurnerCreated{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return nil, err
	}
	if len(wire.EffectRef) == 0 {
		return nil, fmt.Errorf("%w: a burner with no effect reference", ErrMailRemoteRefused)
	}
	self.created = wire
	return wire.EffectRef, nil
}

var (
	_ SidecarEffectStanding = (*mailRemoteBurnerEffect)(nil)
	_ SidecarEndedEffect    = (*mailRemoteBurnerEffect)(nil)
)

// See mailConfigCreateBurnerEffect.Ended.
func (self *mailRemoteBurnerEffect) Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool {
	return self.spare
}

// See SidecarEffectStanding: the receiver still lists the burner the use made, not burned.
func (self *mailRemoteBurnerEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	_, err := self.call.recordedBurner(ctx, effectRef, self.site)
	if errors.Is(err, ErrMailConfigBurned) || errors.Is(err, ErrMailConfigNotMade) {
		return false, nil
	}
	return err == nil, err
}

// A burner made through the receiver (CreateBurner on a paired device; the file header's remote row): its canonical
// action names the site and the local part the receiver's mailcfg names, so this device's gate holds and reserves the act as it
// would the local one.
func (self *mailRemoteCall) createBurner(ctx context.Context, site string, spare bool, action MailConfigActionArgs) (*MailBurnerCreated, error) {
	effect := &mailRemoteBurnerEffect{call: self, site: site, spare: spare}
	canonical := &protocol.CanonicalAction{Kind: uint32(SidecarActionAliasCreate), Alias: mailBurnerLocalPart(site), CategorySite: mailBurnerSite(site)}
	outcome, err := self.gatedAct(ctx, canonical, &action, effect)
	if err != nil {
		return nil, err
	}
	wire := effect.created
	if wire == nil {
		// a recorded outcome, its effect not run again: the receiver's burners say which the use made
		return self.recordedBurner(ctx, outcome.EffectRef, site)
	}
	if wire.Burned {
		// the use's burner was made and burned since: a use makes one burner, and a burned one is no answer
		return nil, ErrMailConfigBurned
	}
	if wire.Label == "" || wire.Address == "" || wire.Info == nil {
		return nil, fmt.Errorf("%w: a burner with no label", ErrMailRemoteRefused)
	}
	created := &MailBurnerCreated{
		Address:      wire.Address,
		Label:        wire.Label,
		EntryId:      wire.EntryId,
		CoverageCopy: wire.CoverageCopy,
		Info:         wire.Info,
	}
	if wire.NoVaultEntry {
		created.EntryId = Id{}
		return created, fmt.Errorf("%w: the receiver did not write it", ErrMailBurnerNoVaultEntry)
	}
	return created, nil
}

// The burner a recorded use made, by the label its effect reference names, read from the receiver's burners: its
// address spelled under the network's label as CreateBurner spells it, and its site's vault entry where the receiver's
// vault holds one at the id the label names. ErrMailConfigUncertain where the receiver lists no such burner, and
// ErrMailConfigNotMade where the use made an address instead.
func (self *mailRemoteCall) recordedBurner(ctx context.Context, effectRef []byte, site string) (*MailBurnerCreated, error) {
	_, label, ok := parseMailConfigEffectRef(effectRef)
	if !ok {
		return nil, fmt.Errorf("%w: an effect reference that names no label", ErrMailConfigUncertain)
	}
	if label == "" {
		// the use made an address, no burner
		return nil, ErrMailConfigNotMade
	}
	burners, err := self.burners(ctx)
	if err != nil {
		return nil, err
	}
	var info *MailBurnerInfo
	for _, burner := range burners {
		if burner.Label == label {
			info = burner
			break
		}
	}
	if info == nil {
		return nil, fmt.Errorf("%w: the receiver lists no burner of the use", ErrMailConfigUncertain)
	}
	if info.State == protocol.MailBurnerState_MAIL_BURNER_BURNED {
		return nil, ErrMailConfigBurned
	}
	binding, _, err := self.client.bound()
	if err != nil {
		return nil, err
	}
	row := self.client.networkRow()
	if binding.Network != nil {
		row = binding.Network()
	}
	if row.Root == "" || row.Label == "" {
		return nil, ErrMailConfigNoZone
	}
	zone := MailZone{Root: strings.TrimSuffix(dnsAsciiLower(row.Root), "."), Net: dnsAsciiLower(row.Label)}
	created := &MailBurnerCreated{Address: mailBurnerLocalPart(site) + "@" + label + "." + zone.Domain(), Label: label, Info: info}
	entryId := mailBurnerVaultEntryId(label)
	if _, err := self.vaultEntry(ctx, entryId); err == nil {
		created.EntryId = entryId
	}
	return created, nil
}

// A burn or a pause through the receiver: an act, never queued.
func (self *mailRemoteCall) burnerAct(ctx context.Context, call string, request *mailRemoteBurnerRequest) error {
	reply, err := self.act(ctx, call, request)
	if err != nil {
		return err
	}
	return reply.Close()
}

// The member's burners as the receiver lists them (MailClient.Burners).
func (self *mailRemoteCall) burners(ctx context.Context) ([]*MailBurnerInfo, error) {
	reply, err := self.read(ctx, MailRemoteCallBurners, struct{}{}, "")
	if err != nil {
		return nil, err
	}
	burners := []*MailBurnerInfo{}
	if err := mailRemoteReplyInto(reply, &burners); err != nil {
		return nil, err
	}
	return burners, nil
}
