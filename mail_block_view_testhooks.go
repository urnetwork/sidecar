//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// What a test outside this package reads of a mailbox's block set (INTEGRATION.md's BW-5 to BW-8): the copy a device
// holds, the owner's receipt of the last file, and the file itself as one device may open it. No wizard, command or
// server shows any of them. Only the sidecar_testhooks build has them, which no release leg is (§22.4).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
)

// One copy of a mailbox's block set.
type MailBlockSetForTest struct {
	Mailbox Id
	// The HMAC key of the tags.
	Key []byte
	// The 16-byte tags in their order in the file, the random ones that pad it among them.
	Tags [][]byte
	// Whether the set holds a real tag.
	Active  bool
	Version uint64
}

// The view of set, whose bytes are the caller's own.
func newMailBlockSetForTest(set *mailBlockSet) *MailBlockSetForTest {
	view := &MailBlockSetForTest{Mailbox: set.Mailbox, Key: bytes.Clone(set.Key), Active: set.Active, Version: set.Version}
	for index := range len(set.Tags) / mailBlockTagSize {
		view.Tags = append(view.Tags, bytes.Clone(set.at(index)))
	}
	return view
}

// The set this device's receiver matches mailbox's mail by, nil while it holds none.
func (self *MailClient) BlockSetForTest(mailbox Id) *MailBlockSetForTest {
	self.blocks.stateLock.RLock()
	defer self.blocks.stateLock.RUnlock()
	if set := self.blocks.sets[mailbox]; set != nil {
		return newMailBlockSetForTest(set)
	}
	return nil
}

// Why this device has not loaded the newest file of the secret repo repo, empty where it has.
func (self *MailClient) BlockProblemForTest(repo Id) string {
	self.blocks.stateLock.RLock()
	defer self.blocks.stateLock.RUnlock()
	return self.blocks.problems[repo]
}

// The owner's receipt of the last block set her devices wrote.
type MailBlockPublicationForTest struct {
	// The secret repo that holds the file.
	Repo Id
	// The receivers the file is sealed to.
	Receivers []Id
	Version   uint64
}

// The receipt as a consented device of the owner's reads it, nil before the first block.
func (self *MailClient) BlockPublicationForTest(ctx context.Context) (*MailBlockPublicationForTest, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	record, err := vault.blockPublication(ctx, false)
	if err != nil || record == nil {
		return nil, err
	}
	return &MailBlockPublicationForTest{Repo: record.Repo, Receivers: record.Receivers, Version: record.Version}, nil
}

// The block key as the vault of a consented device of the owner's opens it, which draws one where none stands.
func (self *MailClient) BlockKeyForTest(ctx context.Context) ([]byte, error) {
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.blockKey(ctx, nil)
}

// The mailbox path of the block key, for a test of who may read it.
func MailBlockKeyPathForTest() string { return mailBlockKeyPath() }

// Reads mailbox's block key on client as the vault's own code reads it, so that a test of who may read it is refused by
// the services alone and not by this device's own gate (mail_vault_gate.go).
func ReadMailBlockKeyForTest(ctx context.Context, client *EvsClient, mailbox Id) error {
	vault, err := NewMailVault(&MailVaultArgs{Repo: client.Repo(mailbox)})
	if err != nil {
		return err
	}
	_, _, err = mailStoreHolderOf(vault.store).readAtHolder(ctx, mailBlockKeyPath(), vault.settings.EntryMaxByteCount)
	return err
}

// The secret repo's one file, as a device that reads the repo has it.
type MailBlockFileForTest struct {
	Content []byte
	Version uint64
	// The devices the file is sealed to.
	Readers []Id
}

// Reads the file of repo on device: evs's or gkm's refusal for a device that may not read the repo, nil where it holds
// no file.
func ReadMailBlockFileForTest(ctx context.Context, device *Sidecar, repo Id) (*MailBlockFileForTest, error) {
	store := deviceSealSidecarStore{sidecar: device}
	file, err := store.readFile(ctx, repo, mailBlockFile, DefaultMailBlockSettings().FileMaxByteCount)
	if err != nil || file == nil {
		return nil, err
	}
	sealed := mailBlockEnvelope{}
	if err := json.Unmarshal(file.Content, &sealed); err != nil {
		return nil, err
	}
	return &MailBlockFileForTest{Content: file.Content, Version: file.Version, Readers: sealed.Readers.Holders()}, nil
}

// Opens content, repo's file, with device's own reader key: ErrDeviceSealNoEntry for a device it is not sealed to.
func OpenMailBlockFileForTest(device *Sidecar, repo Id, mailbox Id, content []byte) (*MailBlockSetForTest, error) {
	sealer, err := newSidecarDeviceSealer(device)
	if err != nil {
		return nil, err
	}
	set, err := mailBlockOpen(DefaultMailBlockSettings(), sealer, device.Identity().SidecarId, repo, mailbox, content)
	if err != nil {
		return nil, err
	}
	return newMailBlockSetForTest(set), nil
}

// A domain whose mailboxes belong to people with nothing in common, for a test that keeps no real name of its own.
func MailPublicInboxDomainForTest() string { return mailBlockGmailDomain }
