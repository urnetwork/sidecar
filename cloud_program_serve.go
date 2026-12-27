//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The clouds' side of ur.io's setup in the person's own cloud (cloud_program.go): the adapters for the page's Sidecars.
// Only that program calls it, so no other links it.

package sidecar

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// What the clouds' program runs on.
type CloudProgramArgs struct {
	// Opens a stream to the page's program.
	Dial StorageProgramDial
	// Nil is the real one.
	Clock Clock
	// The TLS of the clouds' connections, nil for this program's own roots. Tests trust a fake's.
	Tls *tls.Config
}

// The clouds' adapters for the page's Sidecars. Safe for concurrent use.
type CloudProgram struct {
	side  *storageProgramSide
	clock Clock
	tls   *tls.Config

	stateLock sync.Mutex
	hosts     map[Id]*cloudProgramServed
}

// Nothing runs until the page's program opens a stream (ServeConn).
func NewCloudProgram(args *CloudProgramArgs) *CloudProgram {
	self := &CloudProgram{side: newStorageProgramSide(args.Dial), clock: clockOrReal(args.Clock), tls: args.Tls, hosts: map[Id]*cloudProgramServed{}}
	if self.tls == nil {
		self.tls = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	self.side.calls[cloudProgramCallAct] = storageProgramCallOf(self.act)
	self.side.calls[cloudProgramCallClose] = storageProgramCallOf(self.close)
	return self
}

// Serves a stream that the page's program opened.
func (self *CloudProgram) ServeConn(conn net.Conn) {
	self.side.serveConn(conn)
}

// One of the page's Sidecars here: its adapters, made by its first act.
type cloudProgramServed struct {
	program *CloudProgram
	id      Id

	openLock sync.Mutex
	adapters map[string]CloudAdapter

	stateLock sync.Mutex
	acts      int
	lastAct   time.Time
	// the sign-ins begun, by the id that the page knows each by
	signIns map[Id]*CloudSignInStart
}

// The Sidecar of id, which from here has one more act. Those that nobody asked for longer than cloudProgramHostIdle go.
func (self *CloudProgram) served(id Id) *cloudProgramServed {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for other, served := range self.hosts {
		if other != id && served.idleSince(now) {
			delete(self.hosts, other)
		}
	}
	served := self.hosts[id]
	if served == nil {
		served = &cloudProgramServed{program: self, id: id, signIns: map[Id]*CloudSignInStart{}}
		self.hosts[id] = served
	}
	served.stateLock.Lock()
	defer served.stateLock.Unlock()
	served.acts += 1
	served.lastAct = now
	return served
}

// Whether no act runs and none did for cloudProgramHostIdle.
func (self *cloudProgramServed) idleSince(now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.acts == 0 && self.lastAct.Add(cloudProgramHostIdle).Before(now)
}

// An act's end, from which its idle time counts. Sign-ins past their time go.
func (self *cloudProgramServed) done() {
	now := self.program.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acts -= 1
	self.lastAct = now
	for id, start := range self.signIns {
		if start.ExpiresMs != 0 && start.ExpiresMs < now.UnixMilli() {
			delete(self.signIns, id)
		}
	}
}

// See cloudProgramCallClose: what its adapters hold in memory goes at once.
func (self *CloudProgram) close(ctx context.Context, ask *cloudProgramAsk, tell *storageProgramTell) (any, error) {
	served := func() *cloudProgramServed {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		served := self.hosts[ask.HostId]
		delete(self.hosts, ask.HostId)
		return served
	}()
	if served != nil {
		served.openLock.Lock()
		defer served.openLock.Unlock()
		if gcp, ok := served.adapters[CloudGcp].(*CloudGcpAdapter); ok {
			gcp.forget()
		}
		served.adapters = nil
	}
	return &cloudProgramAnswer{}, nil
}

// The adapter for cloud, over what the page has for it.
func (self *cloudProgramServed) adapter(ctx context.Context, cloud string) (CloudAdapter, error) {
	self.openLock.Lock()
	defer self.openLock.Unlock()
	if self.adapters == nil {
		host := &cloudProgramHost{}
		if err := self.ask(ctx, cloudProgramCallHost, &cloudProgramAsk{HostId: self.id}, host); err != nil {
			return nil, err
		}
		adapters, err := self.newAdapters(host)
		if err != nil {
			return nil, err
		}
		self.adapters = adapters
	}
	adapter := self.adapters[cloud]
	if adapter == nil {
		return nil, cloudRefusal(CloudCodeNotOffered, "no such cloud")
	}
	return adapter, nil
}

// Both clouds' adapters, whose keychain and keys are the page's and whose connections go through it.
func (self *cloudProgramServed) newAdapters(host *cloudProgramHost) (map[string]CloudAdapter, error) {
	secrets := &cloudProgramSecrets{served: self}
	keyring, err := NewCloudKeyring(&CloudKeyringArgs{Secrets: secrets, Hardware: &cloudProgramKeys{served: self}, Now: self.program.clock.Now, Settings: host.Settings})
	if err != nil {
		return nil, err
	}
	credentials := NewCloudCredentialStore(secrets)
	client := &http.Client{Transport: self.transport(nil)}
	gcp, err := NewCloudGcpAdapter(&CloudGcpAdapterArgs{
		Keyring: keyring, Credentials: credentials, SidecarId: func() (Id, error) { return host.SidecarId, nil },
		Clock: self.program.clock, HttpClient: client, Oauth: host.Oauth, Browser: true, Settings: host.Settings,
		MtlsTransport: func(certificate *tls.Certificate) http.RoundTripper { return self.transport(certificate) },
	})
	if err != nil {
		return nil, err
	}
	aws, err := NewCloudAwsAdapter(&CloudAwsAdapterArgs{
		Keyring: keyring, Credentials: credentials, Client: client, Now: self.program.clock.Now, Browser: true, Settings: host.Settings,
	})
	if err != nil {
		return nil, err
	}
	return map[string]CloudAdapter{CloudGcp: gcp, CloudAws: aws}, nil
}

// HTTPS over the page's connections, its TLS ended here, presenting certificate where there is one.
func (self *cloudProgramServed) transport(certificate *tls.Certificate) *http.Transport {
	config := self.program.tls.Clone()
	if certificate != nil {
		config.Certificates = []tls.Certificate{*certificate}
	}
	return &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return self.program.side.open(ctx, &storageProgramOpen{HostId: &self.id, Address: address})
		},
		TLSClientConfig:     config,
		ForceAttemptHTTP2:   true,
		IdleConnTimeout:     time.Minute,
		TLSHandshakeTimeout: time.Minute,
	}
}

// One call to the page's program.
func (self *cloudProgramServed) ask(ctx context.Context, name string, args any, result any) error {
	return self.program.side.call(ctx, name, args, result, nil)
}

// One act of an adapter (cloudProgramAsk).
func (self *CloudProgram) act(ctx context.Context, ask *cloudProgramAsk, tell *storageProgramTell) (any, error) {
	served := self.served(ask.HostId)
	defer served.done()
	adapter, err := served.adapter(ctx, ask.Cloud)
	if err != nil {
		return nil, err
	}
	answer := &cloudProgramAnswer{}
	switch ask.Method {
	case cloudProgramPlan:
		answer.Plan, err = adapter.Plan(ctx, ask.Plan)
	case cloudProgramPlanStack:
		answer.Stack, err = adapter.PlanStack(ctx, ask.Create)
	case cloudProgramCreateStack:
		answer.Stack, err = adapter.CreateStack(ctx, ask.Create)
	case cloudProgramFindStack:
		answer.Stack, err = adapter.FindStack(ctx, ask.StackId)
	case cloudProgramReadConsole:
		answer.Console, err = adapter.ReadConsole(ctx, ask.Stack, ask.ByteCount)
	case cloudProgramStart:
		err = adapter.Start(ctx, ask.Stack)
	case cloudProgramStop:
		err = adapter.Stop(ctx, ask.Stack)
	case cloudProgramResize:
		err = adapter.Resize(ctx, ask.Stack, ask.MachineType, ask.DataDiskGiB)
	case cloudProgramDelete:
		err = adapter.Delete(ctx, ask.Stack)
	case cloudProgramErasePaid:
		err = cloudProgramCan(adapter, func(can CloudStackEraser) error { return can.ErasePaid(ctx, ask.Stack) })
	case cloudProgramEraseRest:
		err = cloudProgramCan(adapter, func(can CloudStackEraser) (err error) {
			answer.Parts, err = can.EraseRest(ctx, ask.Stack, ask.Devices)
			return err
		})
	case cloudProgramAddIdentity:
		err = adapter.AddIdentity(ctx, ask.Stack, ask.Identity)
	case cloudProgramRemoveIdentity:
		err = adapter.RemoveIdentity(ctx, ask.Stack, ask.Text)
	case cloudProgramStatus:
		answer.Status, err = adapter.Status(ctx, ask.Stack)
	case cloudProgramDeleteVm:
		err = cloudProgramCan(adapter, func(can CloudVmDeleter) error { return can.DeleteVm(ctx, ask.Stack) })
	case cloudProgramDataDisk:
		err = cloudProgramCan(adapter, func(can CloudMadeDiskDeleter) (err error) {
			answer.Disk, err = can.DataDisk(ctx, ask.Stack)
			return err
		})
	case cloudProgramDeleteDataDisk:
		err = cloudProgramCan(adapter, func(can CloudMadeDiskDeleter) error { return can.DeleteDataDisk(ctx, ask.Stack, ask.Text) })
	case cloudProgramReplaceInvite:
		err = cloudProgramCan(adapter, func(can CloudInviteReplacer) error { return can.ReplaceInvite(ctx, ask.Stack, ask.Text) })
	case cloudProgramIdentityPresent:
		err = cloudProgramCan(adapter, func(can cloudIdentityChecker) (err error) {
			answer.Present, err = can.cloudIdentityPresent(ctx, ask.Stack, ask.Text)
			return err
		})
	case cloudProgramStackFacts:
		err = cloudProgramCan(adapter, func(can CloudFactsAdapter) (err error) {
			answer.Facts, err = can.StackFacts(ctx, ask.StackId, ask.Stack)
			if answer.Facts != nil {
				answer.Stack = answer.Facts.resources
			}
			return err
		})
	case cloudProgramBeginSignIn:
		err = cloudProgramCan(adapter, func(can CloudSignInAdapter) error {
			return served.begun(answer)(can.BeginSignIn(ctx, ask.Begin))
		})
	case cloudProgramBeginConsole:
		err = cloudProgramCan(adapter, func(can CloudConsoleCreator) error {
			return served.begun(answer)(can.BeginConsoleCreate(ctx, ask.Create))
		})
	case cloudProgramSignInProjects:
		err = cloudProgramCan(adapter, func(can CloudProjectLister) error {
			start, err := served.startOf(ask.SignIn, false)
			if err == nil {
				answer.Projects, err = can.SignInProjects(ctx, start, ask.Text)
			}
			return err
		})
	case cloudProgramSignedInAs:
		err = cloudProgramCan(adapter, func(can CloudPersonNamer) (err error) {
			answer.Text, err = can.SignedInAs(ctx, ask.StackId)
			return err
		})
	case cloudProgramEndSignIn:
		err = cloudProgramCan(adapter, func(can CloudSignInAdapter) error {
			start, err := served.startOf(ask.SignIn, true)
			if err == nil {
				answer.Credential, err = can.EndSignIn(ctx, start, ask.Text)
			}
			return err
		})
	case cloudProgramLeaveSignIn:
		err = cloudProgramCan(adapter, func(can CloudSignInLeaver) error {
			start, err := served.startOf(ask.SignIn, true)
			if err == nil {
				can.LeaveSignIn(start)
			}
			return nil
		})
	case cloudProgramLeaveSetup:
		err = cloudProgramCan(adapter, func(can CloudSetupLeaver) error {
			can.LeaveSetup(ask.StackId)
			return nil
		})
	default:
		err = cloudRefusal(CloudCodeInvalid, "no such act")
	}
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// Runs act where adapter can do it.
func cloudProgramCan[T any](adapter CloudAdapter, act func(can T) error) error {
	can, ok := adapter.(T)
	if !ok {
		return cloudRefusal(CloudCodeNotOffered, "the cloud's adapter can't do that")
	}
	return act(can)
}

// Keeps a sign-in that an adapter began, and puts what the page is told of it into answer.
func (self *cloudProgramServed) begun(answer *cloudProgramAnswer) func(start *CloudSignInStart, err error) error {
	return func(start *CloudSignInStart, err error) error {
		if err != nil {
			return err
		}
		id := NewId()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.signIns[id] = start
		answer.SignIn = &cloudProgramSignIn{Id: id, Url: start.Url}
		return nil
	}
}

// The start as its adapter began it, with what the page's wizard has set since. end takes it away, as the wizard does.
func (self *cloudProgramServed) startOf(signIn *cloudProgramSignIn, end bool) (*CloudSignInStart, error) {
	if signIn == nil {
		return nil, cloudRefusal(CloudCodeInvalid, "no sign-in is named")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	begun := self.signIns[signIn.Id]
	if begun == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "no such sign-in is open")
	}
	begun.ExpiresMs = signIn.ExpiresMs
	if end {
		delete(self.signIns, signIn.Id)
	}
	start := &CloudSignInStart{Url: begun.Url, ExpiresMs: signIn.ExpiresMs, stackId: signIn.StackId, adapterState: begun.adapterState}
	ask := &cloudProgramSignInAsk{HostId: self.id, SignInId: signIn.Id}
	if scope := signIn.Scope; scope != nil {
		start.scope = &cloudSignInScope{sidecarId: scope.SidecarId, region: scope.Region, account: scope.Account,
			claimed: scope.Claimed, claimedAccount: scope.ClaimedAccount, planned: scope.Planned}
		start.current = func(ctx context.Context) error {
			return self.ask(ctx, cloudProgramCallSignInCheck, ask, nil)
		}
	}
	start.recordDevice = func(ctx context.Context, credential *CloudCredential) error {
		record := *ask
		record.Credential = credential
		return self.ask(ctx, cloudProgramCallSignInRecord, &record, nil)
	}
	return start, nil
}

// The page's keychain, as far as cloudProgramSecretAsk goes. See SidecarSecrets.
type cloudProgramSecrets struct {
	served *cloudProgramServed
}

// One act on the page's keychain.
func (self *cloudProgramSecrets) ask(act string, name string, value []byte) (*cloudProgramSecretAnswer, error) {
	answer := &cloudProgramSecretAnswer{}
	err := self.served.ask(context.Background(), cloudProgramCallSecret, &cloudProgramSecretAsk{HostId: self.served.id, Act: act, Name: name, Value: value}, answer)
	return answer, err
}

// ErrSidecarStoreAbsent where the page keeps nothing under name.
func (self *cloudProgramSecrets) Get(name string) ([]byte, error) {
	answer, err := self.ask(cloudProgramSecretGet, name, nil)
	if err != nil {
		return nil, err
	}
	if answer.Absent {
		return nil, ErrSidecarStoreAbsent
	}
	return answer.Value, nil
}

// Keeps value under name, in place of what stood there.
func (self *cloudProgramSecrets) Put(name string, value []byte) error {
	_, err := self.ask(cloudProgramSecretPut, name, value)
	return err
}

// Takes away what is kept under name.
func (self *cloudProgramSecrets) Delete(name string) error {
	_, err := self.ask(cloudProgramSecretDelete, name, nil)
	return err
}

// The names kept that begin with prefix.
func (self *cloudProgramSecrets) List(prefix string) ([]string, error) {
	answer, err := self.ask(cloudProgramSecretList, prefix, nil)
	if err != nil {
		return nil, err
	}
	return answer.Names, nil
}

// The device's keys, which the page's program has and signs with. See CloudSigningKeyStore.
type cloudProgramKeys struct {
	served *cloudProgramServed
}

// A signer that has the public key here and asks the page's program for each signature.
func (self *cloudProgramKeys) CloudSigner(stackId Id, create bool) (crypto.Signer, error) {
	signer := &cloudProgramSigner{served: self.served, stackId: stackId}
	answer := &cloudProgramSignAnswer{}
	if err := self.served.ask(context.Background(), cloudProgramCallSign, &cloudProgramSignAsk{HostId: self.served.id, StackId: stackId, Create: create}, answer); err != nil {
		return nil, err
	}
	if answer.Absent {
		return nil, ErrCloudKeyAbsent
	}
	public, err := cloudProgramPublicKey(answer.PublicKey)
	if err != nil {
		return nil, err
	}
	signer.public = public
	return signer, nil
}

// The page's wizard drops a stack's key, never an adapter.
func (self *cloudProgramKeys) DeleteCloudSigner(stackId Id) error {
	return errCloudProgramKey
}

// One stack's key. It signs whole messages alone, as a browser's key does.
type cloudProgramSigner struct {
	served  *cloudProgramServed
	stackId Id
	public  *ecdsa.PublicKey
}

// The stack's public key, as the page named it when the signer was made.
func (self *cloudProgramSigner) Public() crypto.PublicKey {
	return self.public
}

// Refuses: a browser's key signs whole messages (SignMessage).
func (self *cloudProgramSigner) Sign(random io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("the stack's key signs no digest")
}

// See crypto.MessageSigner.
func (self *cloudProgramSigner) SignMessage(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	if options.HashFunc() != crypto.SHA256 {
		return nil, errors.New("the stack's key signs with SHA-256 alone")
	}
	answer := &cloudProgramSignAnswer{}
	if message == nil {
		message = []byte{}
	}
	if err := self.served.ask(context.Background(), cloudProgramCallSign, &cloudProgramSignAsk{HostId: self.served.id, StackId: self.stackId, Message: message}, answer); err != nil {
		return nil, err
	}
	if answer.Absent {
		return nil, ErrCloudKeyAbsent
	}
	return answer.Signature, nil
}
