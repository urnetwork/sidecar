//go:build !ios_extension && !sidecar_http

package sidecar

// git_host_presence.go -- git hosts outside URnetwork among what a browser saves on the person's presence key alone
// (harness_save.go): agents push with such a key by themselves, to the repositories on the person's list, so whoever runs
// the page could open them others.
//
//	asked      for a key that is made, brought or put in another's place, for a repository that is put on the list, takes
//	           another key or is opened to cloud computers, and for a host's key that is trusted from now on
//	not asked  for what only takes away: a key, a repository or a host that is removed, cloud computers that lose one, and
//	           for the name on commits. A repository that a person allowed by an approval was confirmed there
//	said       which key by its name and fingerprint, which repository, which host and its key's fingerprint. No part of
//	           a private key and no passphrase is in a line, in the content or in an error
//
// The question stands before the change takes the setup's lock.

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"

	"golang.org/x/crypto/ssh"
)

// The words and lines of a git host's save, beside harness_save_facts.go's.
const (
	HarnessSaveWordGitKeyMade          = "git_key_made"
	HarnessSaveWordGitKeyBrought       = "git_key_brought"
	HarnessSaveWordGitKeyReplaced      = "git_key_replaced"
	HarnessSaveWordGitRepository       = "git_repository_allowed"
	HarnessSaveWordGitRepositoryClouds = "git_repository_cloud"
	HarnessSaveWordGitHost             = "git_host_trusted"
	// Git reaches the host over this device's own connection, so the host sees its address.
	HarnessSaveWordGitOwnConnection = "git_own_connection"
	// An SSH key, by the name that the person gave it or its kind, and a key's fingerprint.
	HarnessSaveFactGitKey      = "git_key"
	HarnessSaveFactFingerprint = "fingerprint"
)

// What the person confirms, whole: a save that comes to anything else asks anew.
type gitHostSaving struct {
	Word           string         `json:"word"`
	KeyId          Id             `json:"key_id"`
	KeyName        string         `json:"key_name"`
	Public         string         `json:"public"`
	Repository     string         `json:"repository"`
	CloudComputers bool           `json:"cloud_computers"`
	Host           string         `json:"host"`
	Pin            *GitHostKeyPin `json:"pin"`
	OwnConnection  bool           `json:"own_connection"`

	public ssh.PublicKey
	// the repositories that a key in another's place opens
	repositories []string
}

// The lines a person reads on their presence key about this change to git hosts and keys.
func (self *gitHostSaving) facts() []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(self.Word, map[string]string{
			HarnessSaveWordGitKeyMade: "a new SSH key for git is made", HarnessSaveWordGitKeyBrought: "your own SSH key is added for git",
			HarnessSaveWordGitKeyReplaced: "your SSH key for git is replaced", HarnessSaveWordGitRepository: "agents may use a repository",
			HarnessSaveWordGitRepositoryClouds: "agents may use a repository, on your cloud computers too", HarnessSaveWordGitHost: "a git host's key is trusted",
		}[self.Word])
		if self.Repository != "" {
			facts.name(ApprovalLineRepository, self.Repository)
		}
		if self.Pin != nil {
			facts.name(ApprovalFieldHost, self.Host)
			facts.name(HarnessSaveFactFingerprint, self.Pin.Type+" "+self.Pin.Fingerprint)
			if self.OwnConnection {
				facts.word(ApprovalLineConnectsFrom, ApprovalLineConnectsFrom, HarnessSaveWordGitOwnConnection, "this device's own connection")
			}
		}
		if self.public != nil {
			facts.name(HarnessSaveFactGitKey, cmp.Or(self.KeyName, self.public.Type()))
			facts.name(HarnessSaveFactFingerprint, ssh.FingerprintSHA256(self.public))
		}
		if len(self.repositories) != 0 {
			facts.names(ApprovalLineRepository, self.repositories)
		}
	})
}

// Has the person confirm saving where a browser runs this. An app and ur have asked them by now.
func (self *GitHostSetup) confirmSave(ctx context.Context, repoId Id, saving func() (*gitHostSaving, error)) error {
	gate, err := self.gate(&harnessSaving{save: HarnessSaveGitHost})
	if err != nil || gate.confirmed {
		return err
	}
	asked, err := saving()
	if err != nil || asked == nil {
		return err
	}
	if gate.saving.content, err = json.Marshal(asked); err != nil {
		return err
	}
	gate.saving.facts = asked.facts()
	return gate.confirm(ctx, repoId)
}

// Asks for a key that is about to be sealed, by its public half.
func (self *GitHostSetup) confirmKey(ctx context.Context, memberId Id, args *GitHostKeySaveArgs, public ssh.PublicKey) error {
	return self.confirmSave(ctx, args.KeyId, func() (*gitHostSaving, error) {
		saving := &gitHostSaving{Word: HarnessSaveWordGitKeyMade, KeyId: args.KeyId, KeyName: args.Name, Public: gitHostPublicLine(public, ""), public: public}
		if args.Private != nil {
			saving.Word = HarnessSaveWordGitKeyBrought
		}
		if args.KeyId == (Id{}) {
			return saving, nil
		}
		// what isn't there is refused before the person is asked
		standing, err := self.key(ctx, args.KeyId, memberId)
		if err != nil {
			return nil, err
		}
		if standing == nil {
			return nil, ErrGitHostNotFound
		}
		list, err := self.List(ctx)
		if err != nil {
			return nil, err
		}
		saving.Word = HarnessSaveWordGitKeyReplaced
		for _, repository := range list.Repositories {
			if repository.KeyId == args.KeyId {
				saving.repositories = append(saving.repositories, repository.Address.Name())
			}
		}
		return saving, nil
	})
}

// Asks for a repository that agents may use from now on, with another key than until now, or on cloud computers too.
func (self *GitHostSetup) confirmRepository(ctx context.Context, address *GitHostAddress, entry *GitHostKeyEntry, cloudComputers bool) error {
	return self.confirmSave(ctx, entry.KeyId, func() (*gitHostSaving, error) {
		access, err := self.Access(ctx, address)
		if err != nil {
			return nil, err
		}
		held := access.Repository(address.Name())
		if held != nil && held.KeyId == entry.KeyId && (held.CloudComputers || !cloudComputers) {
			return nil, nil
		}
		public, err := entry.Record.PublicKey()
		if err != nil {
			return nil, err
		}
		saving := &gitHostSaving{
			Word: HarnessSaveWordGitRepository, KeyId: entry.KeyId, KeyName: entry.Record.Name, Public: entry.Record.Public,
			Repository: address.Name(), CloudComputers: cloudComputers, public: public,
		}
		if cloudComputers {
			saving.Word = HarnessSaveWordGitRepositoryClouds
		}
		return saving, nil
	})
}

// Asks for a host's key that git takes from now on, or for this device's own connection to it. One that shows another key
// than the one that stands is refused with nobody asked.
func (self *GitHostSetup) confirmPin(ctx context.Context, address *GitHostAddress, pin GitHostKeyPin, ownConnection bool) error {
	return self.confirmSave(ctx, Id{}, func() (*gitHostSaving, error) {
		access, err := self.Access(ctx, address)
		if err != nil {
			return nil, err
		}
		hostName := address.HostName()
		if pins := access.pins(hostName); len(pins) != 0 {
			if !slices.Equal(pins, []GitHostKeyPin{pin}) {
				return nil, ErrGitHostKeyChanged
			}
			if access.ownConnection(hostName) || !ownConnection {
				return nil, nil
			}
		}
		return &gitHostSaving{Word: HarnessSaveWordGitHost, Host: hostName, Pin: &pin, OwnConnection: ownConnection}, nil
	})
}
