//go:build !ios_extension && !sidecar_http

// The person's own provider keys on one device (DESIGN-THIRD-PASS §56.4, §56.7; R-OWN-1 to R-OWN-3; owner decisions
// 1135 and 1136), over the seal, the keeper and the repos a connection has, so a key takes their seals, their
// versionless writes and their rules on a lost race. The files are provider_key.go's.
//
//   - List and Get: the person's keys, found among their own secret repos. Of two for one provider or address, as two
//     devices connecting at once may leave, every device takes the same one, and Remove takes both.
//   - Save: a key the person typed, on their own device that is not read_only, by an act they confirmed (Confirmed),
//     which only an app's own field and ur's prompt on a terminal give, never a tool, a gateway caller or a program.
//     The caller has shown the disclosure and run the free check: the person's yes is held again here (Admit), and a
//     provider a verified policy took away is refused. A key for a provider that has one replaces it in the
//     same push: a new generation, sealed to this device and to every device that held the last.
//   - SetChoices and ConfirmChoices: the limit and the models, by a confirmed act.
//   - CheckTyped and CheckSaved: the free check (provider_key_check.go).
//   - Open: this device's copy for one call, cleared by the caller, and in the daemon's secret matcher while open. A
//     device with no copy yet asks by the keeper's ask file and answers ErrProviderKeyWaitingForDevice.
//   - Refused, Checked and KeepExit: what a call found out, held to the generation it used, so that the late answer to
//     an old key never stops a new one.
//   - Remove: one press. The record is marked removed and its sealed copies go in that write, then the repo is deleted.
//     A repo that could not be deleted is deleted at the next Save or Remove, and never read as a key meanwhile.
//
// A device the person removed since. evs proves to each reader which device signed the push that wrote a file, and a
// source or choices whose writer is not one of the person's devices now are not simply believed (owner decision 1135):
//
//	a key or an address    never counts. The entry says TypeAgain, no call opens it, and only a key typed again ends it
//	the limit and models   count at their strictest (ProviderKeyChoices.strictest), and the entry holds what was written
//	                       as Unconfirmed, until the person answers (ConfirmChoices) or sets them again
//
// A key in the record that is not the one its source was written with is refused the same way, by the source's digest:
// a removed device could still have put its own key under a good source.
//
// Who: refused on a tagged sidecar, another member's device, a device not consented, every enclave and every page but
// ur.io's own Worker (provider_key_seal.go), and for a change on a read_only one. No secret reaches an error, a log line or an event.
// Barriers: provider_key.write.before and .after around each conditional write, keyed by the repo's id. Safe for
// concurrent use: writeLock makes one of the person's changes at a time on this device (Save, SetChoices, ConfirmChoices,
// AcceptFormer, Remove) and is held across its I/O. What a call found out (changeRecord: Refused, Checked, KeepExit) and
// the keeper's seals don't take it, as another device's can't: each write is held to the version it read, and one that
// lost reads again and decides again, so a call never waits for a person's change. openedLock guards the opened keys,
// never across I/O. Order: writeLock, then openedLock.

package sidecar

import (
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
)

// The component's name (compute_sidecar.go).
const providerKeyComponentName = "provider-keys"

var (
	// A change without the person's confirmation in an app or on their terminal.
	ErrProviderKeyUnconfirmed = errors.New("a provider key changes only by an act its person confirmed")
	// No key stands for that provider or address.
	ErrProviderKeyNotFound = errors.New("no such provider key")
	// A sidecar that may not hold the person's keys: see the file header.
	ErrProviderKeyDevice = errors.New("not a device that holds this person's provider keys")
	// Another address, past the most a person keeps.
	ErrProviderKeyMaxCount = errors.New("the person keeps the most addresses a person may")
	// This device holds no copy yet: it asked, and a device that holds one seals it at its next sync.
	ErrProviderKeyWaitingForDevice = errors.New("Waiting for another of your devices")
	// The key or its address was written by a device the person has removed, or isn't the one its source was typed with.
	ErrProviderKeyTypeAgain = errors.New("this key was typed on a device you removed. Enter a key again")
	// The provider doesn't take the key.
	ErrProviderKeyRefused = errors.New("key_refused: the provider doesn't take this key")
	// A store that knows neither the policy nor the person's yes.
	ErrProviderKeyUnadmitted = errors.New("whether a provider key may be used here isn't known")
	// A network outside format 2's gate, where the files cannot be versionless.
	errProviderKeyVersionless = errors.New("a provider key is versionless, which this network's evs does not take yet")
)

// What builds a ProviderKeyStore.
type providerKeyStoreArgs struct {
	// The seal the keeper keeps with; the store takes its own scope of it.
	Sealer *DeviceSealer
	Repos  connectionRepos
	// Nil reads the defaults.
	Settings *ProviderKeySettings
	// The hosts of the services this device uses, which no address may name.
	ServiceHosts []string
	// The network's private suffixes, read as an address is saved; nil for a network with none.
	PrivateSuffixes func(ctx context.Context) ([]string, error)
	// What a source's key has before the person chose anything; nil for the limit alone.
	Defaults func(source *ProviderKeySource) []*ProviderKeyModel
	// Whether a key of the provider may be used here at all: no verified policy took the provider away, and the person
	// said yes to its disclosure. Nil refuses every key.
	Admit func(ctx context.Context, definition *ProviderKeyDefinition) error
	// Opens the window one request of slug's key leaves by (provider_key_exit.go): held is the exit the key keeps, nil for
	// none, and keep writes another in its place, nil for a key that isn't saved.
	Egress func(ctx context.Context, slug string, held *ServiceExit, keep providerKeyKeepExit) (ServiceEgressDialSession, error)
	// Nil for the platform's certificate authorities.
	Roots *x509.CertPool
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// Asks the keeper for a sync soon; nil for none.
	Poke func()
	// Nil reads crypto/rand.
	Random io.Reader
	// Who asks the person before a change that lets agents do more with a key (provider_key_presence.go); nil asks nobody,
	// and in a browser refuses it.
	Gate func(saving *harnessSaving) (*harnessSaveGate, error)
	// The names of the network's devices, for the question; nil for none.
	DeviceNames func() map[Id]string
}

// The person's provider keys on one device: see the file header.
type ProviderKeyStore struct {
	sealer          *DeviceSealer
	repos           connectionRepos
	settings        *ProviderKeySettings
	serviceHosts    []string
	privateSuffixes func(ctx context.Context) ([]string, error)
	defaults        func(source *ProviderKeySource) []*ProviderKeyModel
	admit           func(ctx context.Context, definition *ProviderKeyDefinition) error
	egress          func(ctx context.Context, slug string, held *ServiceExit, keep providerKeyKeepExit) (ServiceEgressDialSession, error)
	roots           *x509.CertPool
	clock           Clock
	log             Logger
	poke            func()
	random          io.Reader
	gate            func(saving *harnessSaving) (*harnessSaveGate, error)
	deviceNames     func() map[Id]string

	// one change at a time on this device, held across its I/O
	writeLock sync.Mutex
	// ur.io's page Worker alone sets it (InstallPageProviderKeys)
	page atomic.Pointer[providerKeyPageRegistration]

	// the keys opened and not yet cleared, which the matcher holds
	openedLock sync.Mutex
	opened     map[*ProviderKeyOpened]bool
	// removes the store's registration with its Sidecar's matcher; nil for none
	unregisterCustody func()
}

// A store over args.
func newProviderKeyStore(args *providerKeyStoreArgs) (*ProviderKeyStore, error) {
	if args == nil || args.Sealer == nil || args.Repos == nil {
		return nil, errors.New("provider keys: a sealer and a store")
	}
	store := &ProviderKeyStore{
		sealer:          providerKeySealer(args.Sealer),
		repos:           args.Repos,
		settings:        args.Settings,
		serviceHosts:    slices.Clone(args.ServiceHosts),
		privateSuffixes: args.PrivateSuffixes,
		defaults:        args.Defaults,
		admit:           args.Admit,
		egress:          args.Egress,
		roots:           args.Roots,
		clock:           clockOrReal(args.Clock),
		log:             args.Log,
		poke:            args.Poke,
		random:          args.Random,
		gate:            args.Gate,
		deviceNames:     args.DeviceNames,
		opened:          map[*ProviderKeyOpened]bool{},
	}
	if store.gate == nil {
		store.gate = (*Sidecar)(nil).openHarnessSave
	}
	if store.settings == nil {
		store.settings = DefaultProviderKeySettings()
	}
	if store.privateSuffixes == nil {
		store.privateSuffixes = func(ctx context.Context) ([]string, error) { return nil, nil }
	}
	if store.defaults == nil {
		store.defaults = func(source *ProviderKeySource) []*ProviderKeyModel { return nil }
	}
	if store.admit == nil {
		store.admit = func(ctx context.Context, definition *ProviderKeyDefinition) error { return ErrProviderKeyUnadmitted }
	}
	if store.egress == nil {
		store.egress = func(ctx context.Context, slug string, held *ServiceExit, keep providerKeyKeepExit) (ServiceEgressDialSession, error) {
			return nil, ErrServiceEgressUnavailable
		}
	}
	if store.log == nil {
		store.log = NewNoopLogger()
	}
	if store.poke == nil {
		store.poke = func() {}
	}
	if store.random == nil {
		store.random = cryptorand.Reader
	}
	return store, nil
}

// See ComputeCustodySource: a copy of each key a call holds opened now.
func (self *ProviderKeyStore) CustodyCredentials(ctx context.Context) ([][]byte, error) {
	self.openedLock.Lock()
	defer self.openedLock.Unlock()
	credentials := [][]byte{}
	for opened := range self.opened {
		if 0 < len(opened.key) {
			credentials = append(credentials, slices.Clone(opened.key))
		}
	}
	return credentials, nil
}

// Ends the store's registration with its Sidecar's matcher, as the Sidecar ends.
func (self *ProviderKeyStore) close() {
	if self.unregisterCustody != nil {
		self.unregisterCustody()
	}
}

// One key as the store found it, and what of it counts: see the file header.
type ProviderKeyEntry struct {
	RepoId Id
	// The slug its models carry; customkey for an address whose source doesn't read.
	Slug string
	// Nil where provider-key-source.json doesn't read or belongs to another key.
	Source *ProviderKeySource
	// What counts now, never nil.
	Choices *ProviderKeyChoices
	// What a removed device wrote and nobody confirmed; nil where Choices is what was written.
	Unconfirmed *ProviderKeyChoices
	// The devices the person has removed that had this key and that they said nothing about yet: such a device may still
	// hold a copy, which only a new key at the provider ends (§56.4).
	FormerSidecarIds []Id
	// The key has to be typed again, and until then nothing is sent with it.
	TypeAgain bool
	State     ProviderKeyState
	// When the state began and the key was typed, in Unix milliseconds by the writing device's clock.
	StateMs int64
	Check   ProviderKeyCheckState
	CheckMs int64
	// Raised at each key typed.
	Generation uint64
	// The devices that wrote the source and the choices; zero for a file that isn't there.
	SourceSidecarId  Id
	ChoicesSidecarId Id

	record         *ProviderKeyRecord
	recordVersion  uint64
	sourceVersion  uint64
	choicesVersion uint64
}

// Why no call may use the entry's key now, nil where one may. This device's own copy is judged as it is opened.
func (self *ProviderKeyEntry) Usable() error {
	switch {
	case self.State == ProviderKeyStateRemoved:
		return ErrProviderKeyNotFound
	case self.TypeAgain || self.Source == nil:
		return ErrProviderKeyTypeAgain
	case self.State != ProviderKeyStateActive:
		return ErrProviderKeyRefused
	}
	return nil
}

// Whether a comes before b where both stand for one slug: one whose source counts, then the later typed, then the
// lower repo id. The same on every device.
func providerKeyEntryBefore(a *ProviderKeyEntry, b *ProviderKeyEntry) int {
	if a.TypeAgain != b.TypeAgain {
		if b.TypeAgain {
			return -1
		}
		return 1
	}
	savedMs := func(entry *ProviderKeyEntry) int64 {
		if entry.Source == nil {
			return 0
		}
		return entry.Source.SavedMs
	}
	if order := cmp.Compare(savedMs(b), savedMs(a)); order != 0 {
		return order
	}
	return a.RepoId.Cmp(b.RepoId)
}

// This device as a holder of its person's keys: a consented device, an enclave by its switch, a page only by its own purpose
// (provider_key_page.go), and for a change one that is not read_only.
func (self *ProviderKeyStore) member(change bool) (Id, error) {
	me, err := self.sealer.host.self()
	if err != nil {
		return Id{}, err
	}
	if me.MemberId == nil || me.Platform == DeviceSealPlatformPage && self.sealer.pagePurpose == nil || !me.Platform.deviceValid() || change && me.ReadOnly {
		return Id{}, ErrProviderKeyDevice
	}
	consented, err := self.sealer.host.consented(me.SidecarId, *me.MemberId)
	if err != nil {
		return Id{}, err
	}
	if !consented {
		return Id{}, ErrProviderKeyDevice
	}
	return *me.MemberId, nil
}

// The person's keys, by slug, each slug's first being the one that is used. A key being removed is left out.
func (self *ProviderKeyStore) List(ctx context.Context) ([]*ProviderKeyEntry, error) {
	memberId, err := self.member(false)
	if err != nil {
		return nil, err
	}
	entries, err := self.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(entries, func(entry *ProviderKeyEntry) bool { return entry.State == ProviderKeyStateRemoved }), nil
}

// The key a slug's calls use; ErrProviderKeyNotFound for none.
func (self *ProviderKeyStore) Get(ctx context.Context, slug string) (*ProviderKeyEntry, error) {
	entries, err := self.List(ctx)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Slug == slug {
			return entry, nil
		}
	}
	return nil, ErrProviderKeyNotFound
}

// Every entry of memberId's secret repos, those being removed among them.
func (self *ProviderKeyStore) list(ctx context.Context, memberId Id) ([]*ProviderKeyEntry, error) {
	repoIds, err := self.repos.secretRepos(memberId)
	if err != nil {
		return nil, err
	}
	repoIds = repoIds[:min(len(repoIds), max(0, self.sealer.settings.RepoScanMaxCount))]
	entries := []*ProviderKeyEntry{}
	for _, repoId := range repoIds {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := self.read(ctx, repoId, memberId)
		if errors.Is(err, ErrProviderKeyInvalid) || errors.Is(err, errProviderKeyFormat) {
			if self.log.V(1).Enabled() {
				self.log.Infof("[provider-key]the key in %s is passed over: %v", repoId, err)
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if entry != nil {
			entries = append(entries, entry)
		}
	}
	slices.SortFunc(entries, func(a *ProviderKeyEntry, b *ProviderKeyEntry) int {
		if order := cmp.Compare(a.Slug, b.Slug); order != 0 {
			return order
		}
		return providerKeyEntryBefore(a, b)
	})
	return entries, nil
}

// One file of repoId, nil where none stands; ErrProviderKeyInvalid for one past maxByteCount.
func (self *ProviderKeyStore) readFile(ctx context.Context, repoId Id, name string, maxByteCount int) (*deviceSealFile, error) {
	file, err := self.repos.readFile(ctx, repoId, name, maxByteCount)
	if errors.Is(err, errDeviceSealFormat) {
		return nil, fmt.Errorf("%w: %s is longer than %d bytes", ErrProviderKeyInvalid, name, maxByteCount)
	}
	return file, err
}

// The key repoId holds, with each file's writer judged now; nil where no provider-key.json stands. The files are read one
// after another, so a source of another generation is read again, as another device may be replacing the key; one that
// stays another's is no source.
func (self *ProviderKeyStore) read(ctx context.Context, repoId Id, memberId Id) (*ProviderKeyEntry, error) {
	for conflicts := 0; ; conflicts += 1 {
		file, err := self.readFile(ctx, repoId, providerKeyFileName, self.sealer.settings.RecordMaxByteCount)
		if file == nil || err != nil {
			return nil, err
		}
		record, err := parseProviderKeyRecord(file.Content)
		if err != nil {
			return nil, err
		}
		entry := &ProviderKeyEntry{
			RepoId: repoId, State: record.State, StateMs: record.StateMs, Check: record.Check, CheckMs: record.CheckMs,
			Generation: record.Generation, record: record, recordVersion: file.Version,
			Slug: ProviderKeyDefinitionOf(record.Provider).RuleSlug(),
		}
		if err := self.readWriter(record, file.SignerSidecarId, memberId); err != nil {
			return nil, err
		}
		if again, err := self.readSource(ctx, entry, memberId); err != nil {
			return nil, err
		} else if again && conflicts < max(0, self.settings.WriteRetryCount) {
			continue
		}
		if err := self.readChoices(ctx, entry, memberId); err != nil {
			return nil, err
		}
		return entry, self.readFormer(entry, memberId)
	}
}

// Counts the device that wrote record among those that had its key, where it is the person's no more: it may have taken its
// own entry out with its last write. It is counted in the record itself, so the next write of this device keeps it.
func (self *ProviderKeyStore) readWriter(record *ProviderKeyRecord, writer Id, memberId Id) error {
	if record.Key == nil || writer == (Id{}) {
		return nil
	}
	standing, err := self.sealer.host.consented(writer, memberId)
	if err != nil || standing {
		return err
	}
	tells, err := providerKeyTellsFormer(self.sealer.host, writer)
	if err == nil && tells {
		record.formerHolder(writer)
	}
	return err
}

// Reads entry's source, answering whether it is another generation's.
func (self *ProviderKeyStore) readSource(ctx context.Context, entry *ProviderKeyEntry, memberId Id) (bool, error) {
	entry.TypeAgain = true
	file, err := self.readFile(ctx, entry.RepoId, providerKeySourceFileName, self.settings.FileMaxByteCount)
	if err != nil && !errors.Is(err, ErrProviderKeyInvalid) || file == nil {
		if errors.Is(err, ErrProviderKeyInvalid) {
			err = nil
		}
		return false, err
	}
	entry.sourceVersion, entry.SourceSidecarId = file.Version, file.SignerSidecarId
	source, err := parseProviderKeySource(file.Content, self.settings)
	if err != nil {
		// what doesn't read names no key; the person can still remove it or type one again
		return false, nil
	}
	if source.Provider != entry.record.Provider || source.Generation != entry.record.Generation {
		return source.Provider == entry.record.Provider, nil
	}
	standing, err := self.decides(file.SignerSidecarId, memberId)
	if err != nil {
		return false, err
	}
	entry.Source, entry.Slug, entry.TypeAgain = source, source.Slug(), !standing
	return false, nil
}

// Reads entry's choices and what of them counts.
func (self *ProviderKeyStore) readChoices(ctx context.Context, entry *ProviderKeyEntry, memberId Id) error {
	defaults := &ProviderKeyChoices{Format: providerKeyFormat, LimitNanoUsd: self.settings.LimitDefaultNanoUsd, Models: []*ProviderKeyModel{}}
	if entry.Source != nil {
		for _, model := range self.defaults(entry.Source) {
			defaults.Models = append(defaults.Models, model.Clone())
		}
	}
	entry.Choices = defaults
	file, err := self.readFile(ctx, entry.RepoId, providerKeyChoicesFileName, self.settings.FileMaxByteCount)
	if err != nil && !errors.Is(err, ErrProviderKeyInvalid) {
		return err
	}
	if file == nil {
		if err == nil {
			// nobody chose yet: nothing is picked for the person, and the limit is the one the field would have shown
			defaults.Models = []*ProviderKeyModel{}
		}
		return nil
	}
	entry.choicesVersion, entry.ChoicesSidecarId = file.Version, file.SignerSidecarId
	choices, err := parseProviderKeyChoices(file.Content, self.settings)
	if err != nil {
		defaults.Models = []*ProviderKeyModel{}
		return nil
	}
	standing, err := self.decides(file.SignerSidecarId, memberId)
	if err != nil {
		return err
	}
	if standing {
		entry.Choices = choices
		return nil
	}
	entry.Choices, entry.Unconfirmed = choices.strictest(defaults), choices
	return nil
}

// Reads which devices had entry's key and are the person's no more: those a keeper dropped, those whose entry stands
// because nothing was written since, and the one that wrote the record (readWriter). A device that is the person's again is
// none.
func (self *ProviderKeyStore) readFormer(entry *ProviderKeyEntry, memberId Id) error {
	if entry.record.Key == nil {
		return nil
	}
	held := slices.Clone(entry.record.FormerSidecarIds)
	for _, holder := range entry.record.Key.Holders() {
		if !slices.Contains(held, holder) {
			held = append(held, holder)
		}
	}
	entry.FormerSidecarIds = []Id{}
	accepted := entry.Choices.accepted(entry.Generation)
	for _, holder := range held {
		if slices.Contains(accepted, holder) {
			continue
		}
		standing, err := self.sealer.host.consented(holder, memberId)
		if err != nil {
			return err
		}
		if standing {
			continue
		}
		tells, err := providerKeyTellsFormer(self.sealer.host, holder)
		if err != nil {
			return err
		}
		if tells {
			entry.FormerSidecarIds = append(entry.FormerSidecarIds, holder)
		}
	}
	return nil
}

// What a person connects or replaces a key with.
type ProviderKeySaveArgs struct {
	// The person confirmed it in an app's own field or at ur's prompt on their terminal. False is refused.
	Confirmed bool
	// The provider's id (provider_key_definition.go).
	Provider string
	// custom alone: the address's name and the address as typed.
	Label   string
	Address string
	// Anthropic alone, for a key scoped to the whole organization; empty for none.
	Workspace string
	// As typed or pasted; read here and never kept. The caller clears it after.
	Key []byte
	// How the free check ended (CheckTyped).
	Check ProviderKeyCheckState
	// The limit and the models the person chose beside it, and nothing else of them: nil leaves what stands, of an address only while it stays the
	// same one, since another service's models and prices are not this one's: then the limit stays and no model does.
	Choices *ProviderKeyChoices
}

// args as a source with no generation, digest or time yet, and the key, a copy the caller clears: every written rule
// held, before anything is asked or sent. What the free check calls too.
func (self *ProviderKeyStore) draft(ctx context.Context, args *ProviderKeySaveArgs) (*ProviderKeySource, []byte, error) {
	definition := ProviderKeyDefinitionOf(args.Provider)
	if definition == nil {
		return nil, nil, fmt.Errorf("%w: no such provider", ErrProviderKeyInvalid)
	}
	source := &ProviderKeySource{Format: providerKeyFormat, Provider: definition.Id, Workspace: args.Workspace}
	if args.Workspace != "" && !providerKeyWorkspaceValid(definition.Id, args.Workspace, self.settings) {
		return nil, nil, fmt.Errorf("%w: a workspace is Anthropic's, wrkspc_ and what its page shows after it", ErrProviderKeyInvalid)
	}
	if definition.Id == ProviderKeyCustom {
		if !ProviderKeyLabelValid(args.Label, self.settings) {
			return nil, nil, fmt.Errorf("%w: a name of up to %d lowercase letters and digits, which no provider has", ErrProviderKeyInvalid, self.settings.LabelMaxByteCount)
		}
		suffixes, err := self.privateSuffixes(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("provider key: the network's own names are not known: %w", err)
		}
		address, err := ParseProviderKeyAddress(args.Address, &ProviderKeyAddressArgs{Settings: self.settings, PrivateSuffixes: suffixes, ServiceHosts: self.serviceHosts})
		if err != nil {
			return nil, nil, err
		}
		source.Label, source.Address = args.Label, address.String()
	} else if args.Label != "" || args.Address != "" {
		return nil, nil, fmt.Errorf("%w: a listed provider has its own address", ErrProviderKeyInvalid)
	}
	key, err := readProviderKeyEntry(args.Key, self.settings)
	if err != nil {
		return nil, nil, err
	}
	if another := providerKeyOfAnother(definition.Id, key); another != nil {
		clear(key)
		return nil, nil, fmt.Errorf("%w: that looks like a key of %s, which goes nowhere else", ErrProviderKeyInvalid, another.Name)
	}
	return source, key, nil
}

// Connects or replaces a key: see the file header. The entry as read back.
func (self *ProviderKeyStore) Save(ctx context.Context, args *ProviderKeySaveArgs) (*ProviderKeyEntry, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrProviderKeyUnconfirmed
	}
	memberId, err := self.decider()
	if err != nil {
		return nil, err
	}
	if !self.repos.versionlessAdmitted() {
		return nil, errProviderKeyVersionless
	}
	switch args.Check {
	case ProviderKeyCheckPassed, ProviderKeyCheckUnchecked, ProviderKeyCheckOpen:
	default:
		return nil, fmt.Errorf("%w: a key is checked before it is saved, or saved unchecked by the person's choice", ErrProviderKeyInvalid)
	}
	source, key, err := self.draft(ctx, args)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	testHookSecret(providerKeySecretKind, key)
	if err := self.admit(ctx, ProviderKeyDefinitionOf(source.Provider)); err != nil {
		return nil, err
	}
	var choices *ProviderKeyChoices
	if args.Choices != nil {
		given := args.Choices.Clone()
		// a word on who had a key is said of a key that stands, never of the one being typed
		given.AcceptedGeneration, given.AcceptedSidecarIds = 0, nil
		if choices, err = self.chosen(given); err != nil {
			return nil, err
		}
	}
	if err := self.confirmKey(ctx, source, choices, args.Check); err != nil {
		return nil, err
	}

	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	entries, err := self.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	self.finishRemovals(ctx, entries)
	entries = slices.DeleteFunc(entries, func(entry *ProviderKeyEntry) bool { return entry.State == ProviderKeyStateRemoved })
	slug := source.Slug()
	standing := slices.IndexFunc(entries, func(entry *ProviderKeyEntry) bool { return entry.Slug == slug })
	if 0 <= standing {
		entry, err := self.replace(ctx, entries[standing], memberId, source, key, args.Check, choices)
		if err != nil {
			return nil, err
		}
		// one press replaces the key of a provider, whichever repo held it
		for _, other := range entries {
			if other.Slug == slug && other.RepoId != entry.RepoId {
				if err := self.removeEntry(ctx, other); err != nil {
					self.log.Warningf("[provider-key]an older key in %s was not removed: %s", other.RepoId, err)
				}
			}
		}
		self.poke()
		return entry, nil
	}
	if source.Provider == ProviderKeyCustom {
		count := 0
		for _, entry := range entries {
			if entry.record.Provider == ProviderKeyCustom {
				count += 1
			}
		}
		if max(0, self.settings.AddressMaxCount) <= count {
			return nil, ErrProviderKeyMaxCount
		}
	}
	repoId, err := self.repos.createRepo(ctx, memberId, args.Confirmed)
	if err != nil {
		return nil, err
	}
	fresh := &ProviderKeyEntry{RepoId: repoId, record: &ProviderKeyRecord{Provider: source.Provider}}
	if err := self.writeKey(ctx, fresh, source, key, args.Check, choices); err != nil {
		if deleteErr := self.repos.deleteRepo(ctx, repoId); deleteErr != nil {
			self.log.Warningf("[provider-key]a key's repo %s left without its files was not deleted: %s", repoId, deleteErr)
		}
		return nil, err
	}
	entry, err := self.readBack(ctx, repoId, memberId)
	if err != nil {
		return nil, err
	}
	self.poke()
	return entry, nil
}

// The choices given as a file holds them, saved now.
func (self *ProviderKeyStore) chosen(given *ProviderKeyChoices) (*ProviderKeyChoices, error) {
	choices := given.Clone()
	choices.Format, choices.SavedMs = providerKeyFormat, self.clock.Now().UnixMilli()
	return choices, choices.check(self.settings)
}

// Writes the key in place of entry's, held to the versions read; a write that lost reads again and writes again.
func (self *ProviderKeyStore) replace(ctx context.Context, entry *ProviderKeyEntry, memberId Id, source *ProviderKeySource, key []byte, check ProviderKeyCheckState, choices *ProviderKeyChoices) (*ProviderKeyEntry, error) {
	for conflicts := 0; ; {
		err := self.writeKey(ctx, entry, source, key, check, choices)
		if err == nil {
			return self.readBack(ctx, entry.RepoId, memberId)
		}
		conflicts += 1
		if !errors.Is(err, errDeviceSealConflict) || max(0, self.settings.WriteRetryCount) < conflicts {
			return nil, err
		}
		if entry, err = self.readBack(ctx, entry.RepoId, memberId); err != nil {
			return nil, err
		}
		if entry.State == ProviderKeyStateRemoved {
			return nil, ErrProviderKeyNotFound
		}
	}
}

// One push of entry's next generation: the key sealed anew for this device and each device that held the last, its
// source, and the choices where the person made some.
func (self *ProviderKeyStore) writeKey(ctx context.Context, entry *ProviderKeyEntry, draft *ProviderKeySource, key []byte, check ProviderKeyCheckState, choices *ProviderKeyChoices) error {
	nowMs := self.clock.Now().UnixMilli()
	nonce := make([]byte, providerKeyNonceByteCount)
	if _, err := io.ReadFull(self.random, nonce); err != nil {
		return fmt.Errorf("provider key: no random bytes: %w", err)
	}
	value := append(nonce, key...)
	defer clear(value)

	if choices == nil && entry.recordVersion != 0 && (entry.Source == nil || entry.Source.Address != draft.Address) {
		choices = entry.Choices.Clone()
		choices.Models, choices.SavedMs = []*ProviderKeyModel{}, nowMs
	}
	source := *draft
	source.Generation, source.SavedMs = entry.record.Generation+1, nowMs
	source.KeySha256 = providerKeyDigest(nonce, key)
	if err := source.check(self.settings); err != nil {
		return err
	}
	secret := &DeviceSealedSecret{Purpose: ProviderKeyPurpose(source.Provider), Platform: DeviceSealPlatformAny}
	if entry.record.Key != nil {
		secret.Entries = slices.Clone(entry.record.Key.Entries)
	}
	if err := secret.Seal(ctx, self.sealer, entry.RepoId, value); err != nil {
		return err
	}
	record := &ProviderKeyRecord{
		Format: providerKeyFormat, Provider: source.Provider, Generation: source.Generation,
		State: ProviderKeyStateActive, StateMs: nowMs, Check: check, CheckMs: nowMs, Key: secret, Exit: entry.record.Exit.clone(),
	}
	if check == ProviderKeyCheckUnchecked {
		record.CheckMs = 0
	}
	writes := []*providerKeyWrite{
		{name: providerKeyFileName, value: record, ifVersion: entry.recordVersion, maxByteCount: self.sealer.settings.RecordMaxByteCount},
		{name: providerKeySourceFileName, value: &source, ifVersion: entry.sourceVersion, maxByteCount: self.settings.FileMaxByteCount},
	}
	if choices != nil {
		writes = append(writes, &providerKeyWrite{name: providerKeyChoicesFileName, value: choices, ifVersion: entry.choicesVersion, maxByteCount: self.settings.FileMaxByteCount})
	}
	return self.write(ctx, entry.RepoId, writes)
}

// One file of a push.
type providerKeyWrite struct {
	name         string
	value        any
	ifVersion    uint64
	maxByteCount int
}

// One push of writes, each versionless and held to the version read: errDeviceSealConflict where another landed between.
func (self *ProviderKeyStore) write(ctx context.Context, repoId Id, writes []*providerKeyWrite) error {
	sealWrites := []*deviceSealWrite{}
	for _, write := range writes {
		content, err := json.Marshal(write.value)
		if err != nil {
			return fmt.Errorf("%w: %s does not marshal", ErrProviderKeyInvalid, write.name)
		}
		if write.maxByteCount < len(content) {
			return fmt.Errorf("%w: %s would pass %d bytes", ErrProviderKeyInvalid, write.name, write.maxByteCount)
		}
		sealWrites = append(sealWrites, &deviceSealWrite{Path: write.name, Content: content, IfVersion: write.ifVersion, Versionless: true})
	}
	testHookBarrier("provider_key.write.before", repoId.String())
	err := self.repos.write(ctx, repoId, sealWrites, nil)
	testHookBarrier("provider_key.write.after", repoId.String())
	return err
}

// repoId's entry after a write; ErrProviderKeyNotFound where none stands.
func (self *ProviderKeyStore) readBack(ctx context.Context, repoId Id, memberId Id) (*ProviderKeyEntry, error) {
	entry, err := self.read(ctx, repoId, memberId)
	if err == nil && entry == nil {
		err = ErrProviderKeyNotFound
	}
	return entry, err
}

// Changes the limit and the models of slug's key by the person's confirmed act: change is given a copy of what counts
// now, which is what the person was shown, and what it leaves is theirs from this device on. A write that lost to
// another device's decides again. Which removed devices the person accepted isn't change's to say (AcceptFormer).
func (self *ProviderKeyStore) SetChoices(ctx context.Context, slug string, confirmed bool, change func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error) (*ProviderKeyEntry, error) {
	return self.changeChoices(ctx, slug, confirmed, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		err := change(entry, choices)
		choices.AcceptedGeneration, choices.AcceptedSidecarIds = entry.Choices.AcceptedGeneration, slices.Clone(entry.Choices.AcceptedSidecarIds)
		return err
	})
}

// SetChoices with the accepted devices change's to say too.
func (self *ProviderKeyStore) changeChoices(ctx context.Context, slug string, confirmed bool, change func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error) (*ProviderKeyEntry, error) {
	if !confirmed {
		return nil, ErrProviderKeyUnconfirmed
	}
	memberId, err := self.decider()
	if err != nil {
		return nil, err
	}
	holds, err := self.confirmChoices(ctx, slug, change)
	if err != nil {
		return nil, err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	entry, err := self.Get(ctx, slug)
	if err != nil {
		return nil, err
	}
	for conflicts := 0; ; {
		if entry.State == ProviderKeyStateRemoved {
			return nil, ErrProviderKeyNotFound
		}
		draft := entry.Choices.Clone()
		if err := change(entry, draft); err != nil {
			return nil, err
		}
		if err := holds(entry, draft); err != nil {
			return nil, err
		}
		choices, err := self.chosen(draft)
		if err != nil {
			return nil, err
		}
		err = self.write(ctx, entry.RepoId, []*providerKeyWrite{{name: providerKeyChoicesFileName, value: choices, ifVersion: entry.choicesVersion, maxByteCount: self.settings.FileMaxByteCount}})
		if err == nil {
			return self.readBack(ctx, entry.RepoId, memberId)
		}
		conflicts += 1
		if !errors.Is(err, errDeviceSealConflict) || max(0, self.settings.WriteRetryCount) < conflicts {
			return nil, err
		}
		if entry, err = self.readBack(ctx, entry.RepoId, memberId); err != nil {
			return nil, err
		}
	}
}

// The person's answer to what a removed device wrote about slug's key (ProviderKeyEntry.Unconfirmed; owner decision
// 1135): with keep, those choices are theirs from now on, and without it, what counted until now is. savedMs is the
// written choices' own time, so an answer to what the screen showed never confirms what stands there since:
// ErrProviderKeyNotFound for choices that aren't there any more.
func (self *ProviderKeyStore) ConfirmChoices(ctx context.Context, slug string, confirmed bool, savedMs int64, keep bool) (*ProviderKeyEntry, error) {
	return self.SetChoices(ctx, slug, confirmed, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		if entry.Unconfirmed == nil || entry.Unconfirmed.SavedMs != savedMs {
			return ErrProviderKeyNotFound
		}
		if keep {
			// what it says of other devices isn't what the person is asked about, and SetChoices leaves it out
			*choices = *entry.Unconfirmed.Clone()
		}
		return nil
	})
}

// The person's word that slug's key needn't be replaced though the devices of sidecarIds had it, which are the ones they
// were shown. ErrProviderKeyNotFound where one of them isn't among those that wait for their word. What a removed device
// wrote is answered first (ConfirmChoices), since this act would settle it unseen. Their word is on the key that stands:
// one typed later is another key, which such a device has only if it got it again.
func (self *ProviderKeyStore) AcceptFormer(ctx context.Context, slug string, confirmed bool, sidecarIds []Id) (*ProviderKeyEntry, error) {
	return self.changeChoices(ctx, slug, confirmed, func(entry *ProviderKeyEntry, choices *ProviderKeyChoices) error {
		if entry.Unconfirmed != nil {
			return fmt.Errorf("%w: a device you removed changed the limit or the models, and that has to be answered first", ErrProviderKeyInvalid)
		}
		if len(sidecarIds) == 0 {
			return ErrProviderKeyNotFound
		}
		choices.AcceptedGeneration, choices.AcceptedSidecarIds = entry.Generation, slices.Clone(choices.accepted(entry.Generation))
		for _, sidecarId := range sidecarIds {
			if !slices.Contains(entry.FormerSidecarIds, sidecarId) {
				return ErrProviderKeyNotFound
			}
			choices.AcceptedSidecarIds = providerKeyFormerWith(choices.AcceptedSidecarIds, sidecarId)
		}
		return nil
	})
}

// Marks the key of generation as one the provider doesn't take, on every device (§56.7).
func (self *ProviderKeyStore) Refused(ctx context.Context, repoId Id, generation uint64) error {
	return self.changeRecord(ctx, repoId, generation, func(record *ProviderKeyRecord, nowMs int64) bool {
		if record.State == ProviderKeyStateRefused {
			return false
		}
		record.State, record.StateMs = ProviderKeyStateRefused, nowMs
		return true
	})
}

// Keeps how a free check of the key of generation ended. One that passed makes a refused key usable again.
func (self *ProviderKeyStore) Checked(ctx context.Context, repoId Id, generation uint64, check ProviderKeyCheckState) error {
	return self.changeRecord(ctx, repoId, generation, func(record *ProviderKeyRecord, nowMs int64) bool {
		if check == ProviderKeyCheckUnchecked {
			return false
		}
		record.Check, record.CheckMs = check, nowMs
		if record.State == ProviderKeyStateRefused {
			record.State, record.StateMs = ProviderKeyStateActive, nowMs
		}
		return true
	})
}

// Keeps next as the one exit the key's calls leave by under auto egress, nil for none, where the key still has previous,
// and answers the exit it has then: another device's where that one was first. ErrProviderKeyNotFound for a key that was
// typed again or removed meanwhile.
func (self *ProviderKeyStore) KeepExit(ctx context.Context, repoId Id, generation uint64, previous *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
	var kept *ServiceExit
	found := false
	err := self.changeRecord(ctx, repoId, generation, func(record *ProviderKeyRecord, nowMs int64) bool {
		found, kept = true, record.Exit.clone()
		same := (record.Exit == nil) == (previous == nil) && (previous == nil || record.Exit.ClientId == previous.ClientId)
		if !same || record.Exit == nil && next == nil {
			return false
		}
		record.Exit, kept = next.clone(), next.clone()
		return true
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrProviderKeyNotFound
	}
	return kept, nil
}

// Writes provider-key.json as change leaves it, where the key is still of generation; a write that lost reads again and
// decides again. It takes no lock: the version read is what holds it beside this device's own changes too (the file
// header). No file the person's own acts are read from is touched, so nothing here can raise a limit or move an address.
func (self *ProviderKeyStore) changeRecord(ctx context.Context, repoId Id, generation uint64, change func(record *ProviderKeyRecord, nowMs int64) bool) error {
	memberId, err := self.member(true)
	if err != nil {
		return err
	}
	for conflicts := 0; ; {
		entry, err := self.readBack(ctx, repoId, memberId)
		if err != nil {
			return err
		}
		if entry.State == ProviderKeyStateRemoved || entry.Generation != generation {
			return nil
		}
		if !change(entry.record, self.clock.Now().UnixMilli()) {
			return nil
		}
		err = self.write(ctx, repoId, []*providerKeyWrite{{name: providerKeyFileName, value: entry.record, ifVersion: entry.recordVersion, maxByteCount: self.sealer.settings.RecordMaxByteCount}})
		if err == nil {
			return nil
		}
		conflicts += 1
		if !errors.Is(err, errDeviceSealConflict) || max(0, self.settings.WriteRetryCount) < conflicts {
			return err
		}
	}
}

// Removes slug's key from every device by the person's one press: see the file header. It can still be used at its
// provider, which the caller says (§56.4).
func (self *ProviderKeyStore) Remove(ctx context.Context, slug string, confirmed bool) error {
	if !confirmed {
		return ErrProviderKeyUnconfirmed
	}
	memberId, err := self.decider()
	if err != nil {
		return err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	entries, err := self.list(ctx, memberId)
	if err != nil {
		return err
	}
	found := false
	var firstErr error
	for _, entry := range entries {
		if entry.Slug != slug && entry.State != ProviderKeyStateRemoved {
			continue
		}
		found = found || entry.Slug == slug
		if err := self.removeEntry(ctx, entry); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if !found {
		return ErrProviderKeyNotFound
	}
	self.poke()
	return firstErr
}

// Marks one entry removed, its sealed copies gone with that write, and deletes its repo. The deletion is tried whether
// or not the mark landed, since either alone ends every new use.
func (self *ProviderKeyStore) removeEntry(ctx context.Context, entry *ProviderKeyEntry) error {
	var markErr error
	if entry.State != ProviderKeyStateRemoved {
		record := *entry.record
		record.State, record.StateMs, record.Key, record.Exit = ProviderKeyStateRemoved, self.clock.Now().UnixMilli(), nil, nil
		markErr = self.write(ctx, entry.RepoId, []*providerKeyWrite{{name: providerKeyFileName, value: &record, ifVersion: entry.recordVersion, maxByteCount: self.sealer.settings.RecordMaxByteCount}})
	}
	if err := self.repos.deleteRepo(ctx, entry.RepoId); err != nil {
		return errors.Join(err, markErr)
	}
	return nil
}

// Deletes the repos of keys already marked removed, whose deletion did not land then.
func (self *ProviderKeyStore) finishRemovals(ctx context.Context, entries []*ProviderKeyEntry) {
	for _, entry := range entries {
		if entry.State != ProviderKeyStateRemoved {
			continue
		}
		if err := self.repos.deleteRepo(ctx, entry.RepoId); err != nil {
			self.log.Warningf("[provider-key]the removed key's repo %s was not deleted: %s", entry.RepoId, err)
		}
	}
}

// A key opened for one call, which the caller clears once the call is done. Not safe for concurrent use.
type ProviderKeyOpened struct {
	Entry *ProviderKeyEntry
	key   []byte
	// the store whose matcher source holds the key until Clear; nil once cleared
	store *ProviderKeyStore
}

// The key; nil once cleared.
func (self *ProviderKeyOpened) Key() []byte {
	return self.key
}

// Zeroes the key and takes it out of the matcher.
func (self *ProviderKeyOpened) Clear() {
	if store := self.store; store != nil {
		func() {
			store.openedLock.Lock()
			defer store.openedLock.Unlock()
			delete(store.opened, self)
		}()
		self.store = nil
	}
	clear(self.key)
	self.key = nil
}

// ErrProviderKeyWaitingForDevice where entry's key has no copy sealed to this device yet. Nothing is opened.
func (self *ProviderKeyStore) copied(entry *ProviderKeyEntry) error {
	me, err := self.sealer.host.self()
	if err != nil {
		return err
	}
	if entry.record == nil || entry.record.Key == nil || entry.record.Key.Entry(me.SidecarId) == nil {
		return ErrProviderKeyWaitingForDevice
	}
	return nil
}

// repoId's key opened for one call: ErrProviderKeyTypeAgain and ErrProviderKeyRefused for an entry no call may use
// (ProviderKeyEntry.Usable). A free check may open a refused one, by recheck.
func (self *ProviderKeyStore) Open(ctx context.Context, repoId Id, recheck bool) (*ProviderKeyOpened, error) {
	memberId, err := self.member(false)
	if err != nil {
		return nil, err
	}
	entry, err := self.readBack(ctx, repoId, memberId)
	if err != nil {
		return nil, err
	}
	if err := entry.Usable(); err != nil && !(recheck && errors.Is(err, ErrProviderKeyRefused)) {
		return nil, err
	}
	if entry.Source.Provider == ProviderKeyCustom {
		// a service this device uses since the address was saved, as after a move to another environment
		if _, err := ParseProviderKeyAddress(entry.Source.Address, &ProviderKeyAddressArgs{Settings: self.settings, ServiceHosts: self.serviceHosts}); err != nil {
			return nil, err
		}
	}
	record := *entry.record
	secret := *record.Key
	secret.Entries = slices.Clone(secret.Entries)
	record.Key = &secret
	value, resealed, err := secret.Open(ctx, self.sealer, repoId)
	if errors.Is(err, ErrDeviceSealNoEntry) {
		self.poke()
		return nil, ErrProviderKeyWaitingForDevice
	}
	if err != nil {
		return nil, err
	}
	defer clear(value)
	if len(value) <= providerKeyNonceByteCount {
		return nil, ErrProviderKeyTypeAgain
	}
	key := slices.Clone(value[providerKeyNonceByteCount:])
	testHookSecret(providerKeySecretKind, key)
	digest := providerKeyDigest(value[:providerKeyNonceByteCount], key)
	if subtle.ConstantTimeCompare([]byte(digest), []byte(entry.Source.KeySha256)) != 1 {
		clear(key)
		return nil, ErrProviderKeyTypeAgain
	}
	if resealed {
		if err := self.write(ctx, repoId, []*providerKeyWrite{{name: providerKeyFileName, value: &record, ifVersion: entry.recordVersion, maxByteCount: self.sealer.settings.RecordMaxByteCount}}); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[provider-key]the re-sealed entry of %s waits for the keeper: %v", repoId, err)
		}
	}
	return self.hold(entry, key), nil
}

// key in the matcher until the answer's Clear, which also zeroes it.
func (self *ProviderKeyStore) hold(entry *ProviderKeyEntry, key []byte) *ProviderKeyOpened {
	opened := &ProviderKeyOpened{Entry: entry, key: key, store: self}
	self.openedLock.Lock()
	defer self.openedLock.Unlock()
	self.opened[opened] = true
	return opened
}

// Registers the store, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(providerKeyComponentName, newSidecarProviderKeyStore, (*ProviderKeyStore).close)
}

// The store over sidecar's own seal, evs and names. Reads nothing of the network while it constructs.
func newSidecarProviderKeyStore(sidecar *Sidecar) (*ProviderKeyStore, error) {
	sealer, err := newSidecarDeviceSealer(sidecar)
	if err != nil {
		return nil, err
	}
	store, err := newProviderKeyStore(&providerKeyStoreArgs{
		Sealer:          sealer,
		Repos:           &connectionSidecarRepos{deviceSealSidecarStore: deviceSealSidecarStore{sidecar: sidecar}},
		ServiceHosts:    providerKeyServiceHosts(sidecar.settings),
		PrivateSuffixes: (&sidecarEgressSidecarNetwork{sidecar: sidecar}).PrivateSuffixes,
		Defaults: func(source *ProviderKeySource) []*ProviderKeyModel {
			return providerKeyDefaultModels(source.Provider, clockOrReal(sidecar.clock).Now(), DefaultProviderKeySettings())
		},
		Admit:       sidecar.providerKeyAdmit,
		Egress:      sidecar.providerKeyEgress,
		Clock:       sidecar.clock,
		Log:         sidecar.log,
		Gate:        sidecar.openHarnessSave,
		DeviceNames: sidecar.deviceNames,
		Poke: func() {
			if keeper, err := sidecar.DeviceSealKeeper(); err == nil {
				keeper.Poke()
			}
		},
	})
	if err != nil {
		return nil, err
	}
	// with no place in the matcher a key could reach a tool result, so the store does not construct
	unregister, err := sidecar.RegisterComputeCustody(ComputeCustodyKindConnectionCredential, store)
	if err != nil {
		return nil, err
	}
	store.unregisterCustody = unregister
	return store, nil
}

// The hosts of the services settings name, and the root their networks' names are under.
func providerKeyServiceHosts(settings *SidecarSettings) []string {
	hosts := []string{}
	if settings == nil {
		return hosts
	}
	for _, text := range []string{settings.ApiUrl, settings.PlatformUrl, settings.AuthUrl, settings.EvsUrl, settings.GkmUrl, settings.SocketsUrl, settings.DnsUrl} {
		if parsed, err := url.Parse(text); err == nil && parsed.Hostname() != "" {
			hosts = append(hosts, parsed.Hostname())
		}
	}
	if settings.UserRoot != "" {
		hosts = append(hosts, settings.UserRoot)
	}
	return hosts
}

// This Sidecar's provider keys, or an error wrapping ErrComputeComponentUnavailable that says why there are none.
func (self *Sidecar) ProviderKeyStore() (*ProviderKeyStore, error) {
	return sidecarComputeComponent[ProviderKeyStore](self, providerKeyComponentName)
}
