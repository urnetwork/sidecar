//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The page's side of the clouds' program (cloud_program.go): each Sidecar's adapters as its wizard has them, and what the
// other program may ask of that Sidecar.

package sidecar

import (
	"context"
	"crypto"
	cryptorand "crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/connect"
)

// The program that has the clouds' adapters, as this one reaches it. One is enough for every Sidecar here. Safe for
// concurrent use.
type CloudProgramPage struct {
	side  *storageProgramSide
	hosts storageProgramHeld[*cloudProgramPageHost]
	// a connection to one of the clouds' endpoints for a Sidecar, cloudProgramDial but in tests
	dial func(ctx context.Context, host *cloudProgramPageHost, name string, port uint16) (net.Conn, func(), error)

	stateLock sync.Mutex
	// each Sidecar's, for as long as it is the same device of the same network
	bySidecar map[*Sidecar]*cloudProgramPageHost
}

// dial opens a stream to the other program, starting that where it doesn't run.
func NewCloudProgramPage(dial StorageProgramDial) *CloudProgramPage {
	self := &CloudProgramPage{side: newStorageProgramSide(dial), dial: cloudProgramDial, bySidecar: map[*Sidecar]*cloudProgramPageHost{}}
	self.side.serveStream = self.serveDial
	self.side.calls[cloudProgramCallHost] = storageProgramCallOf(self.host)
	self.side.calls[cloudProgramCallSecret] = storageProgramCallOf(self.secret)
	self.side.calls[cloudProgramCallSign] = storageProgramCallOf(self.sign)
	self.side.calls[cloudProgramCallSignInCheck] = storageProgramCallOf(self.signInCheck)
	self.side.calls[cloudProgramCallSignInRecord] = storageProgramCallOf(self.signInRecord)
	return self
}

// Serves a stream that the other program opened.
func (self *CloudProgramPage) ServeConn(conn net.Conn) {
	self.side.serveConn(conn)
}

// The other program is gone, and with it the sign-ins it had: there is nobody to tell of a Sidecar's end.
func (self *CloudProgramPage) Ended() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, host := range self.bySidecar {
		host.asked.Store(false)
	}
}

// What a Sidecar's wizard runs on (CloudSettings.Host), keys its device's keys for the stacks.
func (self *CloudProgramPage) Host(keys func(sidecar *Sidecar) (CloudSigningKeyStore, error)) func(sidecar *Sidecar) (*CloudWizardHostArgs, error) {
	return func(sidecar *Sidecar) (*CloudWizardHostArgs, error) {
		identity := sidecar.currentIdentity()
		if identity == nil {
			return nil, ErrSidecarNoIdentity
		}
		hardware, err := keys(sidecar)
		if err != nil {
			return nil, err
		}
		host := self.hostOf(sidecar, identity.NetworkId, identity.SidecarId, hardware)
		return &CloudWizardHostArgs{Hardware: hardware, Adapters: map[string]CloudAdapter{
			CloudGcp: &cloudProgramGcp{cloudProgramAdapter: cloudProgramAdapter{host: host, cloud: CloudGcp}},
			CloudAws: &cloudProgramAws{cloudProgramAdapter: cloudProgramAdapter{host: host, cloud: CloudAws}},
		}}, nil
	}
}

// One Sidecar of this program, as it is enrolled now.
type cloudProgramPageHost struct {
	page      *CloudProgramPage
	id        Id
	sidecar   *Sidecar
	networkId Id
	sidecarId Id
	hardware  CloudSigningKeyStore
	settings  *CloudSettings
	// the running program has heard of it
	asked atomic.Bool

	stateLock sync.Mutex
	// the sign-ins whose end the other program is at, by its id for them
	ending map[Id]*CloudSignInStart
}

// sidecar's host. The one of an enrollment that it had before ends here.
func (self *CloudProgramPage) hostOf(sidecar *Sidecar, networkId Id, sidecarId Id, hardware CloudSigningKeyStore) *cloudProgramPageHost {
	settings := sidecar.settings.Cloud
	host, before := func() (*cloudProgramPageHost, *cloudProgramPageHost) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		before := self.bySidecar[sidecar]
		if before != nil && before.networkId == networkId && before.sidecarId == sidecarId {
			return before, nil
		}
		host := &cloudProgramPageHost{page: self, id: NewId(), sidecar: sidecar, networkId: networkId, sidecarId: sidecarId,
			hardware: hardware, settings: settings, ending: map[Id]*CloudSignInStart{}}
		self.bySidecar[sidecar] = host
		self.hosts.set(host.id, host)
		return host, before
	}()
	if before != nil {
		before.close()
	} else {
		context.AfterFunc(sidecar.ctx, func() { self.sidecarEnded(sidecar) })
	}
	return host
}

// Lets a closed Sidecar's host go.
func (self *CloudProgramPage) sidecarEnded(sidecar *Sidecar) {
	host := func() *cloudProgramPageHost {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		host := self.bySidecar[sidecar]
		delete(self.bySidecar, sidecar)
		return host
	}()
	if host != nil {
		host.close()
	}
}

// Ends the host in both programs: a sign-in's token goes at once.
func (self *cloudProgramPageHost) close() {
	self.page.hosts.remove(self.id)
	if self.asked.Load() {
		go self.page.side.call(context.Background(), cloudProgramCallClose, &cloudProgramAsk{HostId: self.id}, nil, nil)
	}
}

// Whether the Sidecar is still the device that the host is for.
func (self *cloudProgramPageHost) current() error {
	identity := self.sidecar.currentIdentity()
	if identity == nil || identity.NetworkId != self.networkId || identity.SidecarId != self.sidecarId {
		return ErrSidecarNoIdentity
	}
	return nil
}

// The host that the other program names, refused once its Sidecar is another device.
func (self *CloudProgramPage) hostNow(id Id) (*cloudProgramPageHost, error) {
	host, err := self.hosts.get(id)
	if err != nil {
		return nil, err
	}
	return host, host.current()
}

// See cloudProgramCallHost.
func (self *CloudProgramPage) host(ctx context.Context, ask *cloudProgramAsk, tell *storageProgramTell) (any, error) {
	host, err := self.hostNow(ask.HostId)
	if err != nil {
		return nil, err
	}
	return &cloudProgramHost{SidecarId: host.sidecarId, Settings: host.settings, Oauth: host.sidecar.settings.Oauth}, nil
}

// See cloudProgramSecretAsk.
func (self *CloudProgramPage) secret(ctx context.Context, ask *cloudProgramSecretAsk, tell *storageProgramTell) (any, error) {
	host, err := self.hostNow(ask.HostId)
	if err != nil {
		return nil, err
	}
	secrets := host.sidecar.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	if !strings.HasPrefix(ask.Name, cloudCredentialRecordPrefix) && !strings.HasPrefix(ask.Name, cloudCaRecordPrefix) {
		return nil, cloudRefusal(CloudCodeInvalid, "not what this device keeps of a stack")
	}
	answer := &cloudProgramSecretAnswer{}
	switch ask.Act {
	case cloudProgramSecretGet:
		answer.Value, err = secrets.Get(ask.Name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			answer.Absent, err = true, nil
		}
	case cloudProgramSecretPut:
		err = secrets.Put(ask.Name, ask.Value)
	case cloudProgramSecretDelete:
		err = secrets.Delete(ask.Name)
	case cloudProgramSecretList:
		answer.Names, err = secrets.List(ask.Name)
	default:
		err = cloudRefusal(CloudCodeInvalid, "no such act on the keychain")
	}
	return answer, err
}

// See cloudProgramSignAsk.
func (self *CloudProgramPage) sign(ctx context.Context, ask *cloudProgramSignAsk, tell *storageProgramTell) (any, error) {
	host, err := self.hostNow(ask.HostId)
	if err != nil {
		return nil, err
	}
	signer, err := host.hardware.CloudSigner(ask.StackId, ask.Create)
	if errors.Is(err, ErrCloudKeyAbsent) {
		return &cloudProgramSignAnswer{Absent: true}, nil
	}
	if err != nil {
		return nil, err
	}
	answer := &cloudProgramSignAnswer{}
	if ask.Message == nil {
		answer.PublicKey, err = x509.MarshalPKIXPublicKey(signer.Public())
	} else {
		answer.Signature, err = crypto.SignMessage(signer, cryptorand.Reader, ask.Message, crypto.SHA256)
	}
	return answer, err
}

// The start of a sign-in whose end is under way.
func (self *CloudProgramPage) endingOf(ask *cloudProgramSignInAsk) (*CloudSignInStart, error) {
	host, err := self.hostNow(ask.HostId)
	if err != nil {
		return nil, err
	}
	host.stateLock.Lock()
	defer host.stateLock.Unlock()
	start := host.ending[ask.SignInId]
	if start == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "no such sign-in is open")
	}
	return start, nil
}

// Whether the sign-in still fits what its wizard began it for (cloudProgramCallSignInCheck).
func (self *CloudProgramPage) signInCheck(ctx context.Context, ask *cloudProgramSignInAsk, tell *storageProgramTell) (any, error) {
	start, err := self.endingOf(ask)
	if err != nil {
		return nil, err
	}
	return &cloudProgramAnswer{}, start.checkScope(ctx)
}

// The wizard's record of the device's credential, written before the cloud trusts it (cloudProgramCallSignInRecord).
func (self *CloudProgramPage) signInRecord(ctx context.Context, ask *cloudProgramSignInAsk, tell *storageProgramTell) (any, error) {
	start, err := self.endingOf(ask)
	if err != nil {
		return nil, err
	}
	if start.recordDevice == nil {
		return &cloudProgramAnswer{}, nil
	}
	return &cloudProgramAnswer{}, start.recordDevice(ctx, ask.Credential)
}

// A connection of the other program, through the Sidecar's own egress. Only the clouds' endpoints are reached, as the
// settings name them, and the TLS on it is the other program's.
func (self *CloudProgramPage) serveDial(conn net.Conn, open *storageProgramOpen) {
	defer conn.Close()
	host, err := self.hostNow(*open.HostId)
	if err != nil {
		return
	}
	name, port, ok := host.settings.endpointOf(open.Address)
	if !ok {
		return
	}
	ctx, cancel := context.WithCancel(host.sidecar.ctx)
	defer cancel()
	remote, release, err := self.dial(ctx, host, name, port)
	if err != nil {
		return
	}
	defer release()
	ended := make(chan struct{}, 2)
	copyTo := func(to net.Conn, from net.Conn) {
		_, _ = io.Copy(to, from)
		ended <- struct{}{}
	}
	go connect.HandleError(func() { copyTo(remote, conn) })
	go connect.HandleError(func() { copyTo(conn, remote) })
	// a side that is done ends both: an HTTP message has its own end
	<-ended
}

// Through the Sidecar's own egress, by the same exit for all of its connections. The answered function ends it.
func cloudProgramDial(ctx context.Context, host *cloudProgramPageHost, name string, port uint16) (net.Conn, func(), error) {
	egress, err := host.sidecar.SidecarEgress()
	if err != nil {
		return nil, nil, err
	}
	session, err := egress.Session(ctx, &SidecarEgressSessionArgs{Egress: AclComputeEgressAuto, Keep: &host.id})
	if err != nil {
		return nil, nil, err
	}
	addrs, err := session.Resolve(ctx, name)
	if err == nil {
		var remote net.Conn
		if remote, err = session.DialPinned(ctx, name, port, addrs); err == nil {
			return remote, func() {
				remote.Close()
				session.Close()
			}, nil
		}
	}
	session.Close()
	return nil, nil, err
}

// address's host and port where it is an endpoint of a cloud that the settings offer, {region} any one label.
func (self *CloudSettings) endpointOf(address string) (string, uint16, bool) {
	host, portText, err := net.SplitHostPort(address)
	port, portErr := strconv.ParseUint(portText, 10, 16)
	if err != nil || portErr != nil {
		return "", 0, false
	}
	for _, offer := range self.Clouds {
		for _, endpoint := range offer.EndpointUrls {
			before, after, isRegional := strings.Cut(endpoint, "{region}")
			parsed, err := url.Parse(before + "region" + after)
			if !isRegional {
				parsed, err = url.Parse(endpoint)
			}
			if err != nil || parsed.Scheme != "https" || parsed.Port() != "" && parsed.Port() != portText || parsed.Port() == "" && port != 443 {
				continue
			}
			if !isRegional {
				if parsed.Hostname() == host {
					return host, uint16(port), true
				}
				continue
			}
			prefix, suffix := strings.TrimPrefix(before, "https://"), strings.TrimSuffix(after, ":"+parsed.Port())
			region, isPrefixed := strings.CutPrefix(host, prefix)
			region, isSuffixed := strings.CutSuffix(region, suffix)
			if isPrefixed && isSuffixed && region != "" && !strings.ContainsAny(region, ".") {
				return host, uint16(port), true
			}
		}
	}
	return "", 0, false
}

// One cloud's adapter, whose acts are the other program's.
type cloudProgramAdapter struct {
	host  *cloudProgramPageHost
	cloud string
}

// The act that ask names, the answer never nil without an error.
func (self *cloudProgramAdapter) act(ctx context.Context, method string, ask *cloudProgramAsk) (*cloudProgramAnswer, error) {
	if err := self.host.current(); err != nil {
		return nil, err
	}
	ask.HostId, ask.Cloud, ask.Method = self.host.id, self.cloud, method
	self.host.asked.Store(true)
	answer := &cloudProgramAnswer{}
	if err := self.host.page.side.call(ctx, cloudProgramCallAct, ask, answer, nil); err != nil {
		return nil, err
	}
	return answer, nil
}

// An act that answers nothing but its error.
func (self *cloudProgramAdapter) do(ctx context.Context, method string, ask *cloudProgramAsk) error {
	_, err := self.act(ctx, method, ask)
	return err
}

// See CloudAdapter, for this and all that follow.
func (self *cloudProgramAdapter) Cloud() string {
	return self.cloud
}

// The machine type and price that the cloud has for the choice.
func (self *cloudProgramAdapter) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	answer, err := self.act(ctx, cloudProgramPlan, &cloudProgramAsk{Plan: args})
	if err != nil {
		return nil, err
	}
	return answer.Plan, nil
}

// Where the stack is going to be, for the wizard's record. It makes nothing.
func (self *cloudProgramAdapter) PlanStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	answer, err := self.act(ctx, cloudProgramPlanStack, &cloudProgramAsk{Create: args})
	if err != nil {
		return nil, err
	}
	return answer.Stack, nil
}

// Makes the stack in the person's cloud.
func (self *cloudProgramAdapter) CreateStack(ctx context.Context, args *CloudCreateArgs) (*CloudStackResources, error) {
	answer, err := self.act(ctx, cloudProgramCreateStack, &cloudProgramAsk{Create: args})
	if err != nil {
		return nil, err
	}
	return answer.Stack, nil
}

// The stack that the cloud holds under the id, nil where it holds none.
func (self *cloudProgramAdapter) FindStack(ctx context.Context, stackId Id) (*CloudStackResources, error) {
	answer, err := self.act(ctx, cloudProgramFindStack, &cloudProgramAsk{StackId: stackId})
	if err != nil {
		return nil, err
	}
	return answer.Stack, nil
}

// What the VM wrote on its serial console.
func (self *cloudProgramAdapter) ReadConsole(ctx context.Context, stack *CloudStackResources, maxByteCount int64) ([]byte, error) {
	answer, err := self.act(ctx, cloudProgramReadConsole, &cloudProgramAsk{Stack: stack, ByteCount: maxByteCount})
	if err != nil {
		return nil, err
	}
	return answer.Console, nil
}

// Starts the stopped VM.
func (self *cloudProgramAdapter) Start(ctx context.Context, stack *CloudStackResources) error {
	return self.do(ctx, cloudProgramStart, &cloudProgramAsk{Stack: stack})
}

// Stops the running VM.
func (self *cloudProgramAdapter) Stop(ctx context.Context, stack *CloudStackResources) error {
	return self.do(ctx, cloudProgramStop, &cloudProgramAsk{Stack: stack})
}

// Another machine type, a larger data disk, or both.
func (self *cloudProgramAdapter) Resize(ctx context.Context, stack *CloudStackResources, machineType string, dataDiskGiB int64) error {
	return self.do(ctx, cloudProgramResize, &cloudProgramAsk{Stack: stack, MachineType: machineType, DataDiskGiB: dataDiskGiB})
}

// Deletes all of the stack, its data disk too.
func (self *cloudProgramAdapter) Delete(ctx context.Context, stack *CloudStackResources) error {
	return self.do(ctx, cloudProgramDelete, &cloudProgramAsk{Stack: stack})
}

// See CloudStackEraser.
func (self *cloudProgramAdapter) ErasePaid(ctx context.Context, stack *CloudStackResources) error {
	return self.do(ctx, cloudProgramErasePaid, &cloudProgramAsk{Stack: stack})
}

// See CloudStackEraser.
func (self *cloudProgramAdapter) EraseRest(ctx context.Context, stack *CloudStackResources, devices []CloudStackDevice) ([]CloudStackPart, error) {
	answer, err := self.act(ctx, cloudProgramEraseRest, &cloudProgramAsk{Stack: stack, Devices: devices})
	if err != nil {
		return nil, err
	}
	return answer.Parts, nil
}

// Lets another device of the person act on the stack.
func (self *cloudProgramAdapter) AddIdentity(ctx context.Context, stack *CloudStackResources, identity *CloudDeviceIdentity) error {
	return self.do(ctx, cloudProgramAddIdentity, &cloudProgramAsk{Stack: stack, Identity: identity})
}

// Ends the access of the device with that certificate.
func (self *cloudProgramAdapter) RemoveIdentity(ctx context.Context, stack *CloudStackResources, certificateSha256 string) error {
	return self.do(ctx, cloudProgramRemoveIdentity, &cloudProgramAsk{Stack: stack, Text: certificateSha256})
}

// What the cloud says of the VM now.
func (self *cloudProgramAdapter) Status(ctx context.Context, stack *CloudStackResources) (*CloudVmStatus, error) {
	answer, err := self.act(ctx, cloudProgramStatus, &cloudProgramAsk{Stack: stack})
	if err != nil {
		return nil, err
	}
	return answer.Status, nil
}

// See cloudIdentityChecker.
func (self *cloudProgramAdapter) cloudIdentityPresent(ctx context.Context, stack *CloudStackResources, digest string) (bool, error) {
	answer, err := self.act(ctx, cloudProgramIdentityPresent, &cloudProgramAsk{Stack: stack, Text: digest})
	return err == nil && answer.Present, err
}

// See CloudFactsAdapter.
func (self *cloudProgramAdapter) StackFacts(ctx context.Context, stackId Id, claimed *CloudStackResources) (*CloudStackFacts, error) {
	answer, err := self.act(ctx, cloudProgramStackFacts, &cloudProgramAsk{StackId: stackId, Stack: claimed})
	if err != nil {
		return nil, err
	}
	if answer.Facts != nil {
		answer.Facts.resources = answer.Stack
	}
	return answer.Facts, nil
}

// The page's name of a sign-in that the other program holds.
type cloudProgramSignInKey Id

// A start as it crosses, nil for another adapter's.
func newCloudProgramSignIn(start *CloudSignInStart) (*cloudProgramSignIn, error) {
	if start != nil {
		if key, ok := start.AdapterState().(cloudProgramSignInKey); ok {
			signIn := &cloudProgramSignIn{Id: Id(key), ExpiresMs: start.ExpiresMs, StackId: start.stackId}
			if scope := start.scope; scope != nil {
				signIn.Scope = &cloudProgramSignInScope{SidecarId: scope.sidecarId, Region: scope.region, Account: scope.account,
					Claimed: scope.claimed, ClaimedAccount: scope.claimedAccount, Planned: scope.planned}
			}
			return signIn, nil
		}
	}
	return nil, cloudRefusal(CloudCodeInvalid, "not this cloud's sign-in")
}

// A sign-in that the other program began, as the page's wizard holds it: its page and the id that stands for it there.
func (self *cloudProgramAdapter) begun(answer *cloudProgramAnswer, err error) (*CloudSignInStart, error) {
	if err != nil {
		return nil, err
	}
	if answer.SignIn == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "the cloud's program began no sign-in")
	}
	start := &CloudSignInStart{Url: answer.SignIn.Url}
	start.SetAdapterState(cloudProgramSignInKey(answer.SignIn.Id))
	return start, nil
}

// See CloudSignInAdapter.
func (self *cloudProgramAdapter) BeginSignIn(ctx context.Context, args *CloudSignInBeginArgs) (*CloudSignInStart, error) {
	return self.begun(self.act(ctx, cloudProgramBeginSignIn, &cloudProgramAsk{Begin: args}))
}

// While the other program ends the sign-in it can ask for the start's check and record, by the start kept here.
func (self *cloudProgramAdapter) EndSignIn(ctx context.Context, start *CloudSignInStart, answer string) (*CloudCredential, error) {
	signIn, err := newCloudProgramSignIn(start)
	if err != nil {
		return nil, err
	}
	self.host.stateLock.Lock()
	self.host.ending[signIn.Id] = start
	self.host.stateLock.Unlock()
	defer func() {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		delete(self.host.ending, signIn.Id)
	}()
	ended, err := self.act(ctx, cloudProgramEndSignIn, &cloudProgramAsk{SignIn: signIn, Text: answer})
	if err != nil {
		return nil, err
	}
	return ended.Credential, nil
}

// Google's, with what only its adapter can do.
type cloudProgramGcp struct {
	cloudProgramAdapter
}

// See CloudSignInNamed.
func (self *cloudProgramGcp) SignsIn() bool {
	return self.host.settings.Gcp.signsIn(true)
}

// See CloudProjectLister.
func (self *cloudProgramGcp) SignInProjects(ctx context.Context, start *CloudSignInStart, redirectUrl string) ([]*CloudProject, error) {
	signIn, err := newCloudProgramSignIn(start)
	if err != nil {
		return nil, err
	}
	answer, err := self.act(ctx, cloudProgramSignInProjects, &cloudProgramAsk{SignIn: signIn, Text: redirectUrl})
	if err != nil {
		return nil, err
	}
	return answer.Projects, nil
}

// See CloudPersonNamer.
func (self *cloudProgramGcp) SignedInAs(ctx context.Context, stackId Id) (string, error) {
	answer, err := self.act(ctx, cloudProgramSignedInAs, &cloudProgramAsk{StackId: stackId})
	if err != nil {
		return "", err
	}
	return answer.Text, nil
}

// See CloudSignInLeaver.
func (self *cloudProgramGcp) LeaveSignIn(start *CloudSignInStart) {
	signIn, err := newCloudProgramSignIn(start)
	if err != nil || !self.host.asked.Load() {
		return
	}
	go self.do(self.host.sidecar.ctx, cloudProgramLeaveSignIn, &cloudProgramAsk{SignIn: signIn})
}

// See CloudSetupLeaver.
func (self *cloudProgramGcp) LeaveSetup(stackId Id) {
	// waited for, so that it can't take the next sign-in's setup
	if self.host.asked.Load() {
		self.do(self.host.sidecar.ctx, cloudProgramLeaveSetup, &cloudProgramAsk{StackId: stackId})
	}
}

// Asked of the settings alone, which both programs have. See CloudAdapter.
func (self *cloudProgramGcp) MissingToMake(kind string) string {
	return self.host.settings.Gcp.missingToMake(kind, true)
}

// See CloudInviteReplacer.
func (self *cloudProgramGcp) ReplaceInvite(ctx context.Context, stack *CloudStackResources, invite string) error {
	return self.do(ctx, cloudProgramReplaceInvite, &cloudProgramAsk{Stack: stack, Text: invite})
}

// See CloudVmDeleter.
func (self *cloudProgramGcp) DeleteVm(ctx context.Context, stack *CloudStackResources) error {
	return self.do(ctx, cloudProgramDeleteVm, &cloudProgramAsk{Stack: stack})
}

// See CloudMadeDiskDeleter, for this and the next.
func (self *cloudProgramGcp) DataDisk(ctx context.Context, stack *CloudStackResources) (*CloudDataDisk, error) {
	answer, err := self.act(ctx, cloudProgramDataDisk, &cloudProgramAsk{Stack: stack})
	if err != nil {
		return nil, err
	}
	return answer.Disk, nil
}

// Deletes the disk only where it is the one that diskId names and nothing has it attached.
func (self *cloudProgramGcp) DeleteDataDisk(ctx context.Context, stack *CloudStackResources, diskId string) error {
	return self.do(ctx, cloudProgramDeleteDataDisk, &cloudProgramAsk{Stack: stack, Text: diskId})
}

// See cloudStackNames.
func (self *cloudProgramGcp) checkStack(resources *CloudStackResources) error {
	_, err := cloudGcpStackOf(resources)
	return err
}

// AWS's, whose stack the person makes in their console.
type cloudProgramAws struct {
	cloudProgramAdapter
}

// See CloudConsoleCreator.
func (self *cloudProgramAws) BeginConsoleCreate(ctx context.Context, args *CloudCreateArgs) (*CloudSignInStart, error) {
	return self.begun(self.act(ctx, cloudProgramBeginConsole, &cloudProgramAsk{Create: args}))
}

// Asked of the settings alone, which both programs have. See CloudAdapter.
func (self *cloudProgramAws) MissingToMake(kind string) string {
	config, err := newCloudAwsConfig(self.host.settings)
	if err != nil {
		return "the AWS settings can't be read"
	}
	return cloudAwsMissingToMake(config)
}

// See cloudConsolePager.
func (self *cloudProgramAws) stackPage(stackId Id, region string) (string, error) {
	config, err := newCloudAwsConfig(self.host.settings)
	if err != nil {
		return "", err
	}
	return cloudAwsOutputsLink(config, cloudAwsStackName(stackId), region)
}
