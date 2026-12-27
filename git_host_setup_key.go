//go:build !ios_extension && !sidecar_http

// The SSH keys of a GitHostSetup (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1147): one a person makes or
// brings on any of their devices and uses on all of them.
//
//	made     on the device, or read once from a file the person chose. Its record holds the private half sealed to
//	         the devices alone (git_host_key_record.go), as an owner-bound secret repo of its own
//	shared   the first device seals it to itself; each other device of the person gets its copy from one that has it,
//	         by the keeper every sealed value of theirs goes by (oauth_seal_ask.go). No enclave and no other member's
//	         device gets one, and a page only as git_host_page.go says
//	used     Signer opens it for one handshake. Until its release the bytes stand in the daemon's secret matcher, so no
//	         tool result carries them, and are cleared with it. No call answers the private half
//	replaced everywhere by one write. Removing a key here doesn't end it at a host, which the page says
//
// See git_host_setup.go for whose word counts and the locks.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"golang.org/x/crypto/ssh"
)

// A key in use, its bytes in the matcher.
type gitHostKeyOpened struct {
	private []byte
}

// See ComputeCustodySource: a copy of each key in use now.
func (self *GitHostSetup) CustodyCredentials(ctx context.Context) ([][]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	credentials := [][]byte{}
	for opened := range self.opened {
		credentials = append(credentials, slices.Clone(opened.private))
	}
	return credentials, nil
}

// One of the person's keys, as a page shows it.
type GitHostKeyEntry struct {
	// The key's repo, which a repository's row names it by.
	KeyId  Id
	Record *GitHostKeyRecord
	// Whether this device has a copy.
	Here bool
	// The devices that had this key and are the person's no more, until a new key stands in its place.
	FormerSidecarIds []Id

	version uint64
}

// The person's keys, the first made first, and the ids of those that don't read.
func (self *GitHostSetup) keys(ctx context.Context, memberId Id, repoIds []Id) ([]*GitHostKeyEntry, []Id, error) {
	entries, unread := []*GitHostKeyEntry{}, []Id{}
	for _, repoId := range repoIds {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		entry, err := self.key(ctx, repoId, memberId)
		if errors.Is(err, ErrGitHostKeyRecordInvalid) {
			unread = append(unread, repoId)
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if entry != nil {
			entries = append(entries, entry)
		}
	}
	slices.SortStableFunc(entries, func(a *GitHostKeyEntry, b *GitHostKeyEntry) int {
		return int(min(1, max(-1, a.Record.SavedMs-b.Record.SavedMs)))
	})
	return entries, unread, nil
}

// The key repoId holds, nil where it holds none.
func (self *GitHostSetup) key(ctx context.Context, repoId Id, memberId Id) (*GitHostKeyEntry, error) {
	file, err := self.repos.readFile(ctx, repoId, gitHostKeyFileName, self.sealer.settings.RecordMaxByteCount)
	if errors.Is(err, errDeviceSealFormat) {
		return nil, ErrGitHostKeyRecordInvalid
	}
	if file == nil || err != nil {
		return nil, err
	}
	record, err := parseGitHostKeyRecord(file.Content, self.settings)
	if err != nil {
		return nil, err
	}
	me, err := self.sealer.host.self()
	if err != nil {
		return nil, err
	}
	entry := &GitHostKeyEntry{KeyId: repoId, Record: record, Here: record.Key.Entry(me.SidecarId) != nil, version: file.Version}
	held := slices.Clone(record.FormerSidecarIds)
	for _, holder := range record.Key.Holders() {
		if !slices.Contains(held, holder) {
			held = append(held, holder)
		}
	}
	for _, holder := range held {
		standing, err := self.sealer.host.consented(holder, memberId)
		if err != nil {
			return nil, err
		}
		if !standing {
			entry.FormerSidecarIds = append(entry.FormerSidecarIds, holder)
		}
	}
	return entry, nil
}

// What the person makes or brings a key with.
type GitHostKeySaveArgs struct {
	// The person's own act in an app or at ur's prompt. False is refused.
	Confirmed bool
	// The key it replaces everywhere, zero for a further one.
	KeyId Id
	// What the person calls it.
	Name string
	// A key of theirs, as its file or as pasted, read here and never kept; nil makes a new one. The caller clears both.
	Private    []byte
	Passphrase []byte
}

// Makes or takes a key and seals it to this device, and to every device that had the one it replaces.
func (self *GitHostSetup) SaveKey(ctx context.Context, args *GitHostKeySaveArgs) (saved *GitHostKeyEntry, ended error) {
	if args == nil || !args.Confirmed {
		return nil, ErrGitHostUnconfirmed
	}
	memberId, err := self.member(gitHostActChange)
	if err != nil {
		return nil, err
	}
	if !self.repos.versionlessAdmitted() {
		return nil, errGitHostVersionless
	}
	if !gitHostKeyNameValid(args.Name, self.settings) {
		return nil, ErrGitHostPersonInvalid
	}
	var key *gitHostPersonKey
	if args.Private == nil {
		key, err = newGitHostPersonKey(self.random)
	} else {
		key, err = readGitHostPersonKey(args.Private, args.Passphrase, self.settings)
	}
	if err != nil {
		return nil, err
	}
	defer clear(key.private)
	testHookSecret(gitHostKeySecretKind, key.private)
	record := func() *GitHostKeyRecord {
		return &GitHostKeyRecord{
			Format: gitHostKeyFormat, Name: args.Name, Public: gitHostPublicLine(key.public, ""), Brought: args.Private != nil,
			SavedMs: self.clock.Now().UnixMilli(), Key: &DeviceSealedSecret{Purpose: gitHostKeySealPurpose, Platform: DeviceSealPlatformAny},
		}
	}

	if err := self.confirmKey(ctx, memberId, args, key.public); err != nil {
		return nil, err
	}

	defer func() {
		if ended == nil {
			self.changed()
		}
	}()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	repoIds, err := self.secretRepos(memberId)
	if err != nil {
		return nil, err
	}
	if args.KeyId == (Id{}) {
		entries, unread, err := self.keys(ctx, memberId, repoIds)
		if err != nil {
			return nil, err
		}
		if self.settings.KeyCount <= len(entries)+len(unread) {
			return nil, ErrGitHostMaxCount
		}
		repoId, err := self.repos.createRepo(ctx, memberId, args.Confirmed)
		if err != nil {
			return nil, err
		}
		if err := self.writeKey(ctx, repoId, record(), key.private, 0); err != nil {
			if deleteErr := self.repos.deleteRepo(ctx, repoId); deleteErr != nil {
				self.log.Warningf("[git-host]a key's repo %s left without its file was not deleted: %s", repoId, deleteErr)
			}
			return nil, err
		}
		self.poke()
		return self.key(ctx, repoId, memberId)
	}
	if !slices.Contains(repoIds, args.KeyId) {
		return nil, ErrGitHostNotFound
	}
	for conflicts := 0; ; {
		standing, err := self.key(ctx, args.KeyId, memberId)
		if err != nil {
			return nil, err
		}
		if standing == nil {
			return nil, ErrGitHostNotFound
		}
		next := record()
		next.Key.Entries = slices.Clone(standing.Record.Key.Entries)
		if err = self.writeKey(ctx, args.KeyId, next, key.private, standing.version); err == nil {
			self.poke()
			return self.key(ctx, args.KeyId, memberId)
		}
		conflicts += 1
		if !errors.Is(err, errDeviceSealConflict) || max(0, self.settings.WriteRetryCount) < conflicts {
			return nil, err
		}
	}
}

// Seals a key into its record and writes it, held to the version read.
func (self *GitHostSetup) writeKey(ctx context.Context, repoId Id, record *GitHostKeyRecord, private []byte, ifVersion uint64) error {
	if err := record.Key.Seal(ctx, self.sealer, repoId, private); err != nil {
		return err
	}
	if err := record.check(self.settings); err != nil {
		return err
	}
	return self.write(ctx, repoId, gitHostKeyFileName, record, ifVersion)
}

// Removes a key from every device. The repositories it opened are asked again, and the public half still stands at the
// hosts it was added to, which the caller says.
func (self *GitHostSetup) RemoveKey(ctx context.Context, confirmed bool, keyId Id) (ended error) {
	if !confirmed {
		return ErrGitHostUnconfirmed
	}
	memberId, err := self.member(gitHostActChange)
	if err != nil {
		return err
	}
	defer func() {
		if ended == nil {
			self.changed()
		}
	}()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	repoIds, err := self.secretRepos(memberId)
	if err != nil {
		return err
	}
	if !slices.Contains(repoIds, keyId) {
		return ErrGitHostNotFound
	}
	if entry, err := self.key(ctx, keyId, memberId); err != nil && !errors.Is(err, ErrGitHostKeyRecordInvalid) {
		return err
	} else if err == nil && entry == nil {
		// a secret repo of another use
		return ErrGitHostNotFound
	}
	return self.repos.deleteRepo(ctx, keyId)
}

// See gitHostAuthority.
func (self *GitHostSetup) Signer(ctx context.Context, keyId Id) (ssh.Signer, func(), error) {
	memberId, err := self.member(gitHostActUse)
	if err != nil {
		return nil, nil, err
	}
	repoIds, err := self.secretRepos(memberId)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Contains(repoIds, keyId) {
		return nil, nil, ErrGitHostNoKey
	}
	entry, err := self.key(ctx, keyId, memberId)
	if err != nil {
		return nil, nil, err
	}
	if entry == nil {
		return nil, nil, ErrGitHostNoKey
	}
	private, resealed, err := entry.Record.Key.Open(ctx, self.sealer, keyId)
	if errors.Is(err, ErrDeviceSealNoEntry) {
		self.poke()
		return nil, nil, ErrGitHostKeyWaiting
	}
	if err != nil {
		return nil, nil, err
	}
	testHookSecret(gitHostKeySecretKind, private)
	signer, err := openGitHostPersonKey(private)
	if err == nil {
		var public ssh.PublicKey
		if public, err = entry.Record.PublicKey(); err == nil && !bytes.Equal(public.Marshal(), signer.PublicKey().Marshal()) {
			// not the key the page shows
			err = ErrGitHostKeyUnusable
		}
	}
	if err != nil {
		clear(private)
		return nil, nil, err
	}
	if resealed {
		if err := self.write(ctx, keyId, gitHostKeyFileName, entry.Record, entry.version); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[git-host]the re-sealed copy of %s waits for the keeper: %v", keyId, err)
		}
	}
	opened := &gitHostKeyOpened{private: private}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.opened[opened] = true
	return signer, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.opened, opened)
		clear(opened.private)
	}, nil
}
