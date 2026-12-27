//go:build !ios_extension && !sidecar_http

// The member's calendar links (DESIGN-COMPUTE §23.6's Where, Who sets it, In use and Removed; R-MAILCAL-4,
// D-MAILCAL-3, IC-18, I-7; MAILCAL-M13-01): one owner-bound secret repo per link, created by the member's consented
// device that saves it, with no label or display name in the config repo, so other members' devices, tagged sidecars
// and other members' enclaves see one more secret repo id and nothing of the link.
//
//   - List: the member's consented devices find their links by reading link.json in each of the member's own secret
//     repos in the verified state, where one stands (the same kind holds the ACME key and connections), at most
//     LinkRepoScanMaxCount repos in id order. Desktops' daemons, phones' apps and the member's agents' enclaves read them
//     alike (CO-43); a tagged sidecar or another member's device reads none.
//   - Save: a person, on their own device that is not read_only, by a command confirmed on /dev/tty or in the app's UI
//     (Confirmed). A new label makes a new repo and a new salt; a member keeps at most MemberLinkMaxCount links, so a
//     ninth is refused. A label that stands is replaced in place: its repo id and salt kept, its secret sealed anew,
//     for this device and for every device that held an entry. link.json is versionless, and a network whose evs
//     does not take versionless files yet saves no link, so a replaced secret never leaves a version behind.
//   - SetDefault: the new default is written before the old one is cleared, so a reader between the two sees two and
//     takes the newest saved (CalendarLinkDefault), which the new one is.
//   - Remove: deletes the link's repo now (DESIGN §11.12), so the sealed copies go with it.
//   - Open: the record with its secret opened for one call, the caller clearing it after (CalendarLinkOpened.Clear).
//
// Every write is held to the version this device read (EvsPathWrite.IfVersion, an EXACT_HEAD push): a new link's is
// create-only, and a write that lost to another device's reads link.json again and reapplies, up to
// LinkWriteRetryCount times. No Harness tool, MCP tool or agent reaches Save, SetDefault or Remove: they take the
// person's confirmation, which only ur's /dev/tty prompt and the apps' UI give (MAILCAL-M13-04).
//
// A secret reaches no error, log line or event here, and testHookSecret sees it at each seal and open. While a call
// holds a link opened, from Open until its Clear, the secret is in the daemon's secret matcher (ComputeCustodySource,
// §2.5, CONTRACTS C-41), so no tool result of the call carries it; once cleared it is no longer held anywhere, as
// §23.6's In use row asks. Barriers: calendar_link.write.before and .after around each conditional write, keyed by the
// repo's id. Safe for concurrent use: writeLock makes one change of links at a time on this device, held across its
// I/O; openedLock guards the opened links, never across I/O; reads take no lock. Order: writeLock, then openedLock.

package sidecar

import (
	"cmp"
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// The component's name (compute_sidecar.go).
const calendarLinkComponentName = "calendar-links"

var (
	// A change of links without the person's confirmation on /dev/tty or in an app's UI (§23.6's Who sets it).
	ErrCalendarLinkUnconfirmed = errors.New("a calendar link changes only by a command its person confirmed")
	// A new link past the member's MemberLinkMaxCount.
	ErrCalendarLinkMaxCount = errors.New("the member keeps the most calendar links a member may")
	// No link stands under that repo id or label.
	ErrCalendarLinkNotFound = errors.New("no such calendar link")
	// A sidecar that may not keep the member's links: a tagged sidecar, another member's device, a device not
	// consented, or, for a change, a read_only one.
	ErrCalendarLinkRefused = errors.New("not a device of the member that keeps calendar links")
	// A network outside format 2's gate, where link.json cannot be versionless.
	errCalendarLinkVersionless = errors.New("link.json is versionless, which this network's evs does not take yet")
)

// What the store reads and writes of the member's repos in evs: the keeper's store, and the creation and deletion of a
// link's repo. A test fakes it. Safe for concurrent use.
type calendarLinkRepos interface {
	deviceSealStore
	// A new owner-bound secret repo of memberId's, with no label or display name; confirmed is the person's
	// confirmation of the command that makes it.
	createRepo(ctx context.Context, memberId Id, confirmed bool) (Id, error)
	// Deletes repoId now (DESIGN §11.12).
	deleteRepo(ctx context.Context, repoId Id) error
	// Whether this network's evs takes versionless files (format 2's gate).
	versionlessAdmitted() bool
	// See connectionRepos.awaitVersionlessAdmitted.
	awaitVersionlessAdmitted(ctx context.Context, timeout time.Duration) (bool, error)
}

// What builds a CalendarLinkStore.
type calendarLinkStoreArgs struct {
	// The seal the keeper keeps with, which seals and opens each link's secret.
	Sealer *DeviceSealer
	Repos  calendarLinkRepos
	// Nil reads the defaults.
	Settings *CalendarSettings
	// Nil reads real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
	// Asks the keeper for a sync soon, after a write, so a device that asks for its entry is answered; nil for none.
	Poke func()
	// Nil reads crypto/rand.
	Random io.Reader
}

// The member's links on one device: see the file header.
type CalendarLinkStore struct {
	sealer   *DeviceSealer
	repos    calendarLinkRepos
	settings *CalendarSettings
	clock    Clock
	log      Logger
	poke     func()
	random   io.Reader

	// one change of links at a time on this device, held across its I/O
	writeLock sync.Mutex

	// the links opened and not yet cleared, whose secrets the matcher holds
	openedLock sync.Mutex
	opened     map[*CalendarLinkOpened]bool
	// removes the store's registration with its Sidecar's matcher; nil for none
	unregisterCustody func()
}

// A store over args.
func newCalendarLinkStore(args *calendarLinkStoreArgs) (*CalendarLinkStore, error) {
	if args == nil || args.Sealer == nil || args.Repos == nil {
		return nil, errors.New("calendar links: a sealer and a store")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultCalendarSettings()
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	random := args.Random
	if random == nil {
		random = cryptorand.Reader
	}
	poke := args.Poke
	if poke == nil {
		poke = func() {}
	}
	return &CalendarLinkStore{
		sealer:   args.Sealer,
		repos:    args.Repos,
		settings: settings,
		clock:    clockOrReal(args.Clock),
		log:      log,
		poke:     poke,
		random:   random,
		opened:   map[*CalendarLinkOpened]bool{},
	}, nil
}

// See ComputeCustodySource: a copy of each secret a call holds opened now, none where none is.
func (self *CalendarLinkStore) CustodyCredentials(ctx context.Context) ([][]byte, error) {
	self.openedLock.Lock()
	defer self.openedLock.Unlock()
	credentials := [][]byte{}
	for opened := range self.opened {
		if 0 < len(opened.secret) {
			credentials = append(credentials, slices.Clone(opened.secret))
		}
	}
	return credentials, nil
}

// Ends the store's registration with its Sidecar's matcher, as the Sidecar ends.
func (self *CalendarLinkStore) close() {
	if self.unregisterCustody != nil {
		self.unregisterCustody()
	}
}

// One link as the store found it: its repo id, which names it for good (§23.6's Its identity), the record and the path
// version read.
type CalendarLinkEntry struct {
	RepoId  Id
	Link    *CalendarLink
	Version uint64
}

// Whether a is newer saved than b: its saved time, then its repo id.
func calendarLinkEntryNewer(a *CalendarLinkEntry, b *CalendarLinkEntry) bool {
	if a.Link.Saved.AtMs != b.Link.Saved.AtMs {
		return b.Link.Saved.AtMs < a.Link.Saved.AtMs
	}
	return b.RepoId.Cmp(a.RepoId) < 0
}

// The link new events go to when a call names none (§23.6's default): of the entries marked default, the newest saved;
// nil for none.
func CalendarLinkDefault(entries []*CalendarLinkEntry) *CalendarLinkEntry {
	var chosen *CalendarLinkEntry
	for _, entry := range entries {
		if entry != nil && entry.Link.Default && (chosen == nil || calendarLinkEntryNewer(entry, chosen)) {
			chosen = entry
		}
	}
	return chosen
}

// The link a label names: of the entries under it, the newest saved, as two devices racing a first save may leave
// two; nil for none.
func CalendarLinkByLabel(entries []*CalendarLinkEntry, label string) *CalendarLinkEntry {
	var chosen *CalendarLinkEntry
	for _, entry := range entries {
		if entry != nil && entry.Link.Label == label && (chosen == nil || calendarLinkEntryNewer(entry, chosen)) {
			chosen = entry
		}
	}
	return chosen
}

// This device as a keeper of its member's links: a consented device of the member its admission names, and for a
// change one that is not read_only.
func (self *CalendarLinkStore) member(change bool) (*deviceSealSelf, Id, error) {
	me, err := self.sealer.host.self()
	if err != nil {
		return nil, Id{}, err
	}
	if me.MemberId == nil {
		return nil, Id{}, ErrCalendarLinkRefused
	}
	consented, err := self.sealer.host.consented(me.SidecarId, *me.MemberId)
	if err != nil {
		return nil, Id{}, err
	}
	if !consented || (change && me.ReadOnly) {
		return nil, Id{}, ErrCalendarLinkRefused
	}
	return me, *me.MemberId, nil
}

// The member's links, sorted by label, then newest saved first: see the file header. A repo that holds no link.json is
// passed over, as is a link.json that does not hold to the format or the settings, which no calendar tool may use. A
// repo that another of the member's devices is still making is read again for a time (listSettledRepos).
func (self *CalendarLinkStore) List(ctx context.Context) ([]*CalendarLinkEntry, error) {
	_, memberId, err := self.member(false)
	if err != nil {
		return nil, err
	}
	return self.list(ctx, memberId)
}

// The links of memberId's secret repos, read again while one of the repos is still settling: neither a save, for which
// the person typed a password, nor a tool's look at the calendars ends because of it.
func (self *CalendarLinkStore) list(ctx context.Context, memberId Id) ([]*CalendarLinkEntry, error) {
	return listSettledRepos(ctx, self.clock, self.settings.LinkListRepoWait, self.settings.LinkListRepoWaitCount, func() ([]*CalendarLinkEntry, error) {
		return self.listOnce(ctx, memberId)
	})
}

// One reading of list's.
func (self *CalendarLinkStore) listOnce(ctx context.Context, memberId Id) ([]*CalendarLinkEntry, error) {
	repoIds, err := self.repos.secretRepos(memberId)
	if err != nil {
		return nil, err
	}
	repoIds = repoIds[:min(len(repoIds), max(0, self.settings.LinkRepoScanMaxCount))]
	entries := []*CalendarLinkEntry{}
	for _, repoId := range repoIds {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := self.read(ctx, repoId)
		if errors.Is(err, ErrCalendarLinkInvalid) || errors.Is(err, errCalendarLinkFormat) {
			if self.log.V(1).Enabled() {
				self.log.Infof("[calendar]the link in %s is passed over: %v", repoId, err)
			}
			continue
		}
		if connectionRepoHoldsNone(err) {
			// another device is making or deleting it this moment, or stopped halfway: no link waits on it
			if self.log.V(1).Enabled() {
				self.log.Infof("[calendar]%s holds no link: %v", repoId, err)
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
	slices.SortFunc(entries, func(a *CalendarLinkEntry, b *CalendarLinkEntry) int {
		if order := cmp.Compare(a.Link.Label, b.Link.Label); order != 0 {
			return order
		}
		if calendarLinkEntryNewer(a, b) {
			return -1
		}
		if calendarLinkEntryNewer(b, a) {
			return 1
		}
		return 0
	})
	return entries, nil
}

// The link repoId holds, read and checked; nil where no link.json stands.
func (self *CalendarLinkStore) read(ctx context.Context, repoId Id) (*CalendarLinkEntry, error) {
	file, err := self.repos.readFile(ctx, repoId, calendarLinkFileName, self.settings.LinkRecordMaxByteCount)
	if errors.Is(err, errDeviceSealFormat) {
		return nil, fmt.Errorf("%w: link.json is longer than %d bytes", ErrCalendarLinkInvalid, self.settings.LinkRecordMaxByteCount)
	}
	if err != nil {
		return nil, err
	}
	if file == nil {
		return nil, nil
	}
	link, err := parseCalendarLinkRecord(file.Content)
	if err != nil {
		return nil, err
	}
	if err := link.check(self.settings, self.sealer.settings); err != nil {
		return nil, err
	}
	return &CalendarLinkEntry{RepoId: repoId, Link: link, Version: file.Version}, nil
}

// What a person saves (§23.6's Who sets it): the fields of a link as the save's checks found them (MAILCAL-M13-04
// discovers the calendar, its name, zone and privileges through the egress before it calls Save).
type CalendarLinkSaveArgs struct {
	// The person confirmed the command on /dev/tty or in an app's UI. False is refused.
	Confirmed bool
	Label     string
	Form      CalendarLinkForm
	// caldav: the collection's URL; empty for every other form, an ics address being its Secret.
	Url string
	// caldav: the account's name.
	Username string
	// caldav: the app password; ics: the whole address, webcal:// or https://; empty for the OAuth forms. Read here and
	// never kept; the caller clears it after.
	Secret []byte
	// google, microsoft: the connection's repo id.
	Connection *Id
	Calendar   *CalendarLinkCalendar
	// caldav: the principal URL discovery found.
	Account  string
	Writable bool
	// The calendar's own IANA zone; empty for none.
	TimeZone string
	Default  bool
	// auto, the default where empty, or direct (Q-CONN-16).
	Egress AclComputeEgress
	// caldav, ics: a private name of the network reached over TLS, the pin the save showed, 64 lowercase hex; empty for
	// none (QD-1468).
	Pin string
	// ics: a private name of the network that is a sidecar of it, whose address is plain http (QD-1468); a caldav
	// link's is its Url's own scheme.
	PlainHttp bool
}

// The link args give, before its repo, salt, secret and save are set, and the value its secret seals, a copy the
// caller of draft clears.
func (self *CalendarLinkStore) draft(args *CalendarLinkSaveArgs) (*CalendarLink, []byte, error) {
	refuse := func(message string) error {
		return fmt.Errorf("%w: %s", ErrCalendarLinkInvalid, message)
	}
	link := &CalendarLink{
		Format:   calendarLinkFormat,
		Label:    args.Label,
		Form:     args.Form,
		Writable: args.Writable,
		TimeZone: args.TimeZone,
		Default:  args.Default,
		Egress:   args.Egress,
		Pin:      args.Pin,
	}
	if link.Egress == "" {
		link.Egress = AclComputeEgressAuto
	}
	if args.Calendar != nil {
		calendar := *args.Calendar
		link.Calendar = &calendar
	}
	var value []byte
	switch args.Form {
	case CalendarLinkFormCaldav:
		if len(args.Secret) == 0 {
			return nil, nil, refuse("a caldav link without its app password")
		}
		link.Url = args.Url
		link.Username = args.Username
		link.Account = args.Account
		value = slices.Clone(args.Secret)
	case CalendarLinkFormIcs:
		if args.Url != "" {
			return nil, nil, refuse("an ics address goes in the secret, never the URL")
		}
		address, clearUrl, err := calendarLinkIcsAddress(args.Secret, args.PlainHttp, self.settings)
		if err != nil {
			return nil, nil, err
		}
		link.Url = clearUrl
		value = address
	case CalendarLinkFormGoogle, CalendarLinkFormMicrosoft:
		if len(args.Secret) != 0 {
			return nil, nil, refuse("an OAuth link keeps no secret of its own")
		}
		if args.Connection != nil {
			connection := *args.Connection
			link.Connection = &connection
		}
	default:
		return nil, nil, refuse("a form this build does not take")
	}
	return link, value, nil
}

// Saves a link: see the file header. A label that stands is replaced in place; a new one is made in a repo of its own.
// The saved entry, as read back.
func (self *CalendarLinkStore) Save(ctx context.Context, args *CalendarLinkSaveArgs) (*CalendarLinkEntry, error) {
	if args == nil || !args.Confirmed {
		return nil, ErrCalendarLinkUnconfirmed
	}
	me, memberId, err := self.member(true)
	if err != nil {
		return nil, err
	}
	// an answer still on its way is waited for, not taken for a no (ConnectionStore.awaitKept)
	admitted, err := self.repos.awaitVersionlessAdmitted(ctx, self.settings.LinkGateWaitMax)
	if err != nil {
		return nil, err
	}
	if !admitted {
		return nil, errCalendarLinkVersionless
	}
	draft, value, err := self.draft(args)
	if err != nil {
		return nil, err
	}
	defer clear(value)
	if !CalendarLinkLabelValid(draft.Label, self.settings) {
		return nil, fmt.Errorf("%w: a label outside [a-z0-9][a-z0-9-]{0,%d}", ErrCalendarLinkInvalid, max(0, self.settings.LinkLabelMaxByteCount-1))
	}
	if draft.Form.sealed() {
		testHookSecret(calendarLinkSecretKind, value)
	}

	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	entries, err := self.list(ctx, memberId)
	if err != nil {
		return nil, err
	}
	var entry *CalendarLinkEntry
	if existing := CalendarLinkByLabel(entries, draft.Label); existing != nil {
		entry, err = self.update(ctx, existing.RepoId, func(link *CalendarLink) (*CalendarLink, error) {
			return self.replaced(ctx, existing.RepoId, link, draft, value, me)
		})
	} else {
		if max(0, self.settings.MemberLinkMaxCount) <= len(entries) {
			return nil, ErrCalendarLinkMaxCount
		}
		entry, err = self.create(ctx, memberId, draft, value, me, args.Confirmed)
	}
	if err != nil {
		return nil, err
	}
	if entry.Link.Default {
		self.clearDefaults(ctx, memberId, entry.RepoId)
	}
	self.poke()
	return entry, nil
}

// The link a save makes in place of standing: draft's fields, standing's salt and exit, its secret sealed anew for
// this device and every device that held an entry, saved by this device now. A save makes a link the default, never
// takes that from it: only SetDefault on another link does.
func (self *CalendarLinkStore) replaced(ctx context.Context, repoId Id, standing *CalendarLink, draft *CalendarLink, value []byte, me *deviceSealSelf) (*CalendarLink, error) {
	link := draft.Clone()
	link.Salt = standing.Salt
	link.Exit = standing.Exit.clone()
	link.Default = standing.Default || draft.Default
	link.Saved = &CalendarLinkSaved{SidecarId: me.SidecarId, AtMs: self.clock.Now().UnixMilli()}
	if link.Form.sealed() {
		secret := &DeviceSealedSecret{Purpose: link.Form.sealPurpose(), Platform: DeviceSealPlatformAny}
		if standing.Secret != nil {
			// its holders are sealed anew, each to the ReaderKey gkm serves it now
			secret.Entries = standing.Clone().Secret.Entries
		}
		if err := secret.Seal(ctx, self.sealer, repoId, value); err != nil {
			return nil, err
		}
		link.Secret = secret
	}
	return link, nil
}

// A new link in a repo of its own: the repo made, the salt drawn, the secret sealed for this device, and link.json
// written create-only. Where the write does not land, the repo is deleted, so no empty secret repo is left behind.
func (self *CalendarLinkStore) create(ctx context.Context, memberId Id, draft *CalendarLink, value []byte, me *deviceSealSelf, confirmed bool) (*CalendarLinkEntry, error) {
	salt := make([]byte, calendarLinkSaltByteCount)
	if _, err := io.ReadFull(self.random, salt); err != nil {
		return nil, fmt.Errorf("calendar links: no salt: %w", err)
	}
	repoId, err := self.repos.createRepo(ctx, memberId, confirmed)
	if err != nil {
		return nil, err
	}
	entry, err := func() (*CalendarLinkEntry, error) {
		link := draft.Clone()
		link.Salt = salt
		link.Saved = &CalendarLinkSaved{SidecarId: me.SidecarId, AtMs: self.clock.Now().UnixMilli()}
		if link.Form.sealed() {
			secret := &DeviceSealedSecret{Purpose: link.Form.sealPurpose(), Platform: DeviceSealPlatformAny}
			if err := secret.Seal(ctx, self.sealer, repoId, value); err != nil {
				return nil, err
			}
			link.Secret = secret
		}
		if err := self.write(ctx, repoId, link, 0); err != nil {
			return nil, err
		}
		entry, err := self.read(ctx, repoId)
		if err == nil && entry == nil {
			err = fmt.Errorf("%w: link.json was not there to read back", ErrCalendarLinkNotFound)
		}
		return entry, err
	}()
	if err != nil {
		if deleteErr := self.repos.deleteRepo(ctx, repoId); deleteErr != nil {
			self.log.Warningf("[calendar]a link's repo %s left without its file was not deleted: %s", repoId, deleteErr)
		}
		return nil, err
	}
	return entry, nil
}

// Writes link.json in repoId held to ifVersion, 0 for a create-only write, once the link holds to the format and the
// settings: errDeviceSealConflict where another write landed between.
func (self *CalendarLinkStore) write(ctx context.Context, repoId Id, link *CalendarLink, ifVersion uint64) error {
	if err := link.check(self.settings, self.sealer.settings); err != nil {
		return err
	}
	content, err := link.Marshal()
	if err != nil {
		return err
	}
	if self.settings.LinkRecordMaxByteCount < len(content) {
		return fmt.Errorf("%w: link.json would pass %d bytes", ErrCalendarLinkInvalid, self.settings.LinkRecordMaxByteCount)
	}
	testHookBarrier("calendar_link.write.before", repoId.String())
	err = self.repos.write(ctx, repoId, []*deviceSealWrite{{Path: calendarLinkFileName, Content: content, IfVersion: ifVersion, Versionless: true}}, nil)
	testHookBarrier("calendar_link.write.after", repoId.String())
	return err
}

// Reads repoId's link, applies change to a copy, and writes the result held to the version read; a write that lost to
// another device's reads again and applies again, up to LinkWriteRetryCount times. ErrCalendarLinkNotFound where no
// link stands there. The entry as read back.
func (self *CalendarLinkStore) update(ctx context.Context, repoId Id, change func(link *CalendarLink) (*CalendarLink, error)) (*CalendarLinkEntry, error) {
	conflicts := 0
	for {
		entry, err := self.read(ctx, repoId)
		if err != nil {
			return nil, err
		}
		if entry == nil {
			return nil, ErrCalendarLinkNotFound
		}
		next, err := change(entry.Link.Clone())
		if err != nil {
			return nil, err
		}
		err = self.write(ctx, repoId, next, entry.Version)
		if errors.Is(err, errDeviceSealConflict) {
			conflicts += 1
			if max(0, self.settings.LinkWriteRetryCount) < conflicts {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		written, err := self.read(ctx, repoId)
		if err == nil && written == nil {
			err = ErrCalendarLinkNotFound
		}
		return written, err
	}
}

// Clears default on every link of memberId's but keepRepoId's, each held to the version read. A clear that fails is
// logged and left: a reader that finds two takes the newest saved, which the new default is.
func (self *CalendarLinkStore) clearDefaults(ctx context.Context, memberId Id, keepRepoId Id) {
	entries, err := self.list(ctx, memberId)
	if err != nil {
		self.log.Warningf("[calendar]an older default was not cleared: %s", err)
		return
	}
	for _, entry := range entries {
		if entry.RepoId == keepRepoId || !entry.Link.Default {
			continue
		}
		_, err := self.update(ctx, entry.RepoId, func(link *CalendarLink) (*CalendarLink, error) {
			link.Default = false
			return link, nil
		})
		if err != nil {
			self.log.Warningf("[calendar]the older default %s was not cleared: %s", entry.RepoId, err)
		}
	}
}

// Makes repoId's link the member's default: written, saved by this device now, before every other default is cleared,
// so a reader between the two takes it as the newest saved.
func (self *CalendarLinkStore) SetDefault(ctx context.Context, repoId Id, confirmed bool) (*CalendarLinkEntry, error) {
	if !confirmed {
		return nil, ErrCalendarLinkUnconfirmed
	}
	me, memberId, err := self.member(true)
	if err != nil {
		return nil, err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	entry, err := self.update(ctx, repoId, func(link *CalendarLink) (*CalendarLink, error) {
		link.Default = true
		link.Saved = &CalendarLinkSaved{SidecarId: me.SidecarId, AtMs: self.clock.Now().UnixMilli()}
		return link, nil
	})
	if err != nil {
		return nil, err
	}
	self.clearDefaults(ctx, memberId, repoId)
	return entry, nil
}

// Removes repoId's link by deleting its repo now (§23.6's Removed). A repo that holds no link is refused, so a
// connection's or the cache's repo is never removed as a link.
func (self *CalendarLinkStore) Remove(ctx context.Context, repoId Id, confirmed bool) error {
	if !confirmed {
		return ErrCalendarLinkUnconfirmed
	}
	_, memberId, err := self.member(true)
	if err != nil {
		return err
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	repoIds, err := self.repos.secretRepos(memberId)
	if err != nil {
		return err
	}
	if !slices.Contains(repoIds, repoId) {
		return ErrCalendarLinkNotFound
	}
	// link.json marks a link's repo, whether or not it holds to the format, so the person may remove one that does not
	file, err := self.repos.readFile(ctx, repoId, calendarLinkFileName, self.settings.LinkRecordMaxByteCount)
	switch {
	case errors.Is(err, errDeviceSealFormat):
	case err != nil:
		return err
	case file == nil:
		return ErrCalendarLinkNotFound
	}
	return self.repos.deleteRepo(ctx, repoId)
}

// A link opened for one call (§23.6's In use): the record, and its secret, which the caller clears once the call is
// done. The secret reaches no agent's context, tool result, record entry, approval, error or log. Not safe for
// concurrent use.
type CalendarLinkOpened struct {
	RepoId Id
	Link   *CalendarLink
	secret []byte
	// the store whose matcher source holds the secret until Clear; nil once cleared or for a link with no secret
	store *CalendarLinkStore
}

// caldav's app password, or ics's whole address; nil for the OAuth forms, whose tokens are their connection's.
func (self *CalendarLinkOpened) Secret() []byte {
	return self.secret
}

// Zeroes the secret and takes it out of the matcher; the opened link holds none after.
func (self *CalendarLinkOpened) Clear() {
	if store := self.store; store != nil {
		func() {
			store.openedLock.Lock()
			defer store.openedLock.Unlock()
			delete(store.opened, self)
		}()
		self.store = nil
	}
	clear(self.secret)
	self.secret = nil
}

// repoId's link with its secret opened for one call: see CalendarLinkOpened. Where the entry was sealed to an older
// ReaderKey of this device, the re-sealed one is written back, held to the version read, and a write that does not
// land is the keeper's again at its next sync. A device with no entry that opens gets ErrDeviceSealNoEntry, and the
// keeper is poked, so it asks for one.
func (self *CalendarLinkStore) Open(ctx context.Context, repoId Id) (*CalendarLinkOpened, error) {
	if _, _, err := self.member(false); err != nil {
		return nil, err
	}
	entry, err := self.read(ctx, repoId)
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return nil, ErrCalendarLinkNotFound
	}
	opened := &CalendarLinkOpened{RepoId: repoId, Link: entry.Link}
	if entry.Link.Secret == nil {
		return opened, nil
	}
	link := entry.Link.Clone()
	value, resealed, err := link.Secret.Open(ctx, self.sealer, repoId)
	if errors.Is(err, ErrDeviceSealNoEntry) {
		self.poke()
	}
	if err != nil {
		return nil, err
	}
	testHookSecret(calendarLinkSecretKind, value)
	if resealed {
		if err := self.write(ctx, repoId, link, entry.Version); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[calendar]the re-sealed entry of %s waits for the keeper: %v", repoId, err)
		}
	}
	opened.Link = link
	opened.secret = value
	opened.store = self
	func() {
		self.openedLock.Lock()
		defer self.openedLock.Unlock()
		self.opened[opened] = true
	}()
	return opened, nil
}

// Registers the store, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(calendarLinkComponentName, newSidecarCalendarLinkStore, (*CalendarLinkStore).close)
}

// The store over sidecar's own DeviceSealer, with the keeper's seal settings, and its evs. Reads nothing of the network
// while it constructs.
func newSidecarCalendarLinkStore(sidecar *Sidecar) (*CalendarLinkStore, error) {
	sealer, err := newSidecarDeviceSealer(sidecar)
	if err != nil {
		return nil, err
	}
	var settings *CalendarSettings
	if sidecar.settings != nil {
		settings = sidecar.settings.Calendar
	}
	store, err := newCalendarLinkStore(&calendarLinkStoreArgs{
		Sealer:   sealer,
		Repos:    &calendarLinkSidecarRepos{deviceSealSidecarStore: deviceSealSidecarStore{sidecar: sidecar}},
		Settings: settings,
		Clock:    sidecar.clock,
		Log:      sidecar.log,
		Poke: func() {
			if keeper, err := sidecar.DeviceSealKeeper(); err == nil {
				keeper.Poke()
			}
		},
	})
	if err != nil {
		return nil, err
	}
	// with no place in the matcher a link's secret could reach a tool result, so the store does not construct
	unregister, err := sidecar.RegisterComputeCustody(ComputeCustodyKindCalendarLinkSecret, store)
	if err != nil {
		return nil, err
	}
	store.unregisterCustody = unregister
	return store, nil
}

// This Sidecar's calendar links (§23.6), or an error wrapping ErrComputeComponentUnavailable that says why there are
// none.
func (self *Sidecar) CalendarLinkStore() (*CalendarLinkStore, error) {
	return sidecarComputeComponent[CalendarLinkStore](self, calendarLinkComponentName)
}

// The store's repos over a Sidecar: the keeper's store over its verified state and evs client, and the creation and
// deletion of a link's repo through that client.
type calendarLinkSidecarRepos struct {
	deviceSealSidecarStore
}

// See calendarLinkRepos.
func (self *calendarLinkSidecarRepos) createRepo(ctx context.Context, memberId Id, confirmed bool) (Id, error) {
	client, err := self.evs()
	if err != nil {
		return Id{}, err
	}
	return self.sidecar.createSecretRepo(ctx, client, EvsCreateRepoArgs{OwnerMemberId: &memberId, Confirmed: confirmed})
}

// See calendarLinkRepos.
func (self *calendarLinkSidecarRepos) versionlessAdmitted() bool {
	client, err := self.evs()
	return err == nil && client.Format2Admitted()
}

// See calendarLinkRepos.
func (self *calendarLinkSidecarRepos) awaitVersionlessAdmitted(ctx context.Context, timeout time.Duration) (bool, error) {
	client, err := self.evs()
	if err != nil {
		return false, err
	}
	return client.awaitFormat2Admitted(ctx, timeout)
}
