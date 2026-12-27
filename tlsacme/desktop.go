//go:build !js && (!ios || macos) && !android && !ios_extension && !sidecar_http

package tlsacme

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"

	standardAcme "golang.org/x/crypto/acme"

	"github.com/urnetwork/sidecar"
)

// No CA directory is configured for custom-domain accounts, so nothing reaches a CA.
var ErrNoDirectory = errors.New("no ACME directory is configured for custom-domain accounts")

// The device's admission names no member, whose secret repo would hold the key.
var ErrNoMember = errors.New("this sidecar's admission names no member, whose secret repo would hold the key")

// Let's Encrypt, from the ACME dependency's own directory, for the accounts and the renewals alike.
func Settings() *sidecar.TlsCustomSettings {
	settings := sidecar.DefaultTlsCustomSettings()
	settings.DirectoryUrl = standardAcme.LetsEncryptURL
	return settings
}

// The ordering desktop's parts on one network (DESIGN-DETAILS 17.7): the orderer on the CA's client, the resolvers and
// the network's evs, with the key repos its key change reads. It starts nothing.
type Desktop struct {
	Orderer *sidecar.TlsCustomDomainOrderer
	Repos   sidecar.TlsCustomKeyRepos
	Acme    *Client

	running *sidecar.Sidecar
	evs     *sidecar.EvsClient
}

// running's parts on evs, or why there are none: no CA directory configured, no certs audience, no network. records reads
// public DNS, nil for none, with which no order waits for its host's records.
func NewDesktop(ctx context.Context, running *sidecar.Sidecar, evs *sidecar.EvsClient, settings *sidecar.TlsCustomSettings, records Lookup) (*Desktop, error) {
	if settings == nil || settings.DirectoryUrl == "" {
		return nil, ErrNoDirectory
	}
	acme, err := NewClient(settings.DirectoryUrl, nil, settings)
	if err != nil {
		return nil, err
	}
	var resolves sidecar.TlsCustomResolver = &resolver{resolver: net.DefaultResolver}
	if records != nil {
		resolves = &recordResolver{TlsCustomResolver: resolves, records: records}
	}
	deps, repos, err := running.TlsCustomOrdererDeps(ctx, acme, resolves, newRepoFiles(evs, settings))
	if err != nil {
		return nil, err
	}
	orderer, err := sidecar.NewTlsCustomDomainOrderer(deps, settings)
	if err != nil {
		return nil, err
	}
	return &Desktop{Orderer: orderer, Repos: repos, Acme: acme, running: running, evs: evs}, nil
}

// This member's secret repo of account key files, where a new account's key goes (17.2.13 step 1), made where they have
// none, which confirmed says a person agreed to.
func (self *Desktop) SecretRepo(ctx context.Context, confirmed bool) (secret *sidecar.TlsCustomSecretRepo, created bool, err error) {
	secret, err = self.running.TlsCustomSecretRepo(ctx)
	if err != nil {
		return nil, false, err
	}
	if secret == nil || secret.MemberId == (sidecar.Id{}) {
		return nil, false, ErrNoMember
	}
	if secret.RepoId != (sidecar.Id{}) {
		return secret, false, nil
	}
	if secret.RepoId, err = self.running.CreateTlsCustomSecretRepo(ctx, self.evs, secret.MemberId, confirmed); err != nil {
		return nil, false, err
	}
	return secret, true, nil
}

// The key repos of a key change that the person confirmed: where the key's owner left the network, this device's member
// becomes the next owner of the key and files the shares its other holders read it by (17.2.13 R2).
func (self *Desktop) ConfirmedRepos() (sidecar.TlsCustomKeyRepos, error) {
	return self.running.TlsCustomConfirmedKeyRepos(self.evs)
}

// One public resolver's answer for name, canonical, and qType, a sidecar.DnsWatchType value.
type Lookup func(ctx context.Context, name string, qType uint16) (*sidecar.DnsWatchAnswer, error)

// The system's resolver as 17.2.9's paths ask it.
type resolver struct {
	resolver *net.Resolver
}

var _ sidecar.TlsCustomResolver = (*resolver)(nil)

func (self *resolver) LookupCname(ctx context.Context, name string) (string, error) {
	return self.resolver.LookupCNAME(ctx, name)
}

func (self *resolver) LookupTxt(ctx context.Context, name string) ([]string, error) {
	return self.resolver.LookupTXT(ctx, name)
}

// The same with the public DNS, by which the orderer waits until a host leads to this network.
type recordResolver struct {
	sidecar.TlsCustomResolver
	records Lookup
}

var _ sidecar.TlsCustomRecords = (*recordResolver)(nil)

func (self *recordResolver) LookupRecords(ctx context.Context, name string, qType uint16) (*sidecar.DnsWatchAnswer, error) {
	return self.records(ctx, name, qType)
}

// The key files of the network's secret repos through its evs client (17.2.3): a read of the main ref's newest
// version, at most KeyFileMaxByteCount, and a write that returns once its push committed. Neither waits for a store
// whose holder is away: this desktop's local copy is what it orders with meanwhile.
type repoFiles struct {
	repo     func(repoId sidecar.Id) keyFileRepo
	settings *sidecar.TlsCustomSettings
}

var _ sidecar.TlsCustomRepoFiles = (*repoFiles)(nil)

// What the key files need of a repo, as *sidecar.EvsRepo has it.
type keyFileRepo interface {
	ReadHead(ctx context.Context, args *sidecar.EvsReadArgs, out io.Writer) (*sidecar.EvsFileInfo, error)
	Write(ctx context.Context, args *sidecar.EvsWriteArgs) (*sidecar.EvsWriteResult, error)
}

func newRepoFiles(client *sidecar.EvsClient, settings *sidecar.TlsCustomSettings) *repoFiles {
	return &repoFiles{
		repo:     func(repoId sidecar.Id) keyFileRepo { return client.Repo(repoId) },
		settings: settings,
	}
}

// A buffer that refuses past limit bytes.
type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (self *boundedBuffer) Write(data []byte) (int, error) {
	if self.limit < self.Len()+len(data) {
		return 0, errKeyFileSize
	}
	return self.Buffer.Write(data)
}

// A key file past its bound.
var errKeyFileSize = errors.New("a key file past its bound")

// See sidecar.TlsCustomRepoFiles: any failure to read, a file past its bound alike, is a key file this desktop cannot
// read, and only a read that found none at the path is an absent one.
func (self *repoFiles) ReadKeyFile(ctx context.Context, repoId sidecar.Id, domain string) ([]byte, error) {
	buffer := &boundedBuffer{limit: self.settings.KeyFileMaxByteCount}
	if _, err := self.repo(repoId).ReadHead(ctx, &sidecar.EvsReadArgs{Path: sidecar.TlsCustomKeyFilePath(domain), Fresh: true, NoWait: true}, buffer); err != nil {
		return nil, keyFileUnread(err)
	}
	return buffer.Bytes(), nil
}

// What a read of a key file that failed with err answers. Nothing of err, which may name the path, goes on (I-13).
func keyFileUnread(err error) error {
	if errors.Is(err, sidecar.ErrEvsPathAbsent) || errors.Is(err, sidecar.ErrEvsErased) {
		return sidecar.ErrTlsCustomKeyFileAbsent
	}
	return sidecar.ErrTlsCustomKeyUnavailable
}

// See sidecar.TlsCustomRepoFiles. The path is read first: a write to a store whose holder is away would wait in this
// device's queue, one more at each try, and be delivered long after the change it was made for.
func (self *repoFiles) WriteKeyFile(ctx context.Context, repoId sidecar.Id, domain string, data []byte) error {
	if _, err := self.ReadKeyFile(ctx, repoId, domain); err != nil && !errors.Is(err, sidecar.ErrTlsCustomKeyFileAbsent) {
		return err
	}
	return keyFileWritten(self.repo(repoId).Write(ctx, &sidecar.EvsWriteArgs{
		Path:    sidecar.TlsCustomKeyFilePath(domain),
		Content: bytes.NewReader(data),
		Size:    int64(len(data)),
	}))
}

// What a write of a key file came to. One that waits in this device's queue while its store's holder is away has not
// committed: the CA would be asked to require a key that no other holder can read yet (17.2.13).
func keyFileWritten(result *sidecar.EvsWriteResult, err error) error {
	if err != nil {
		return err
	}
	if result == nil || result.Queued != nil {
		return errKeyFileQueued
	}
	return nil
}

// A key file that waits for its store.
var errKeyFileQueued = errors.New("the key file waits on this computer for the store that holds your secret repo: try again once that store is back")
