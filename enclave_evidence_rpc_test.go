//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// TestEnclaveEvidenceRpc exercises the EVIDENCE types through two verified peer dispatchers.
func TestEnclaveEvidenceRpc(t *testing.T) {
	pair, _, callerIdentity, enclaveIdentity := newTestAdmissionPair(t)
	caller := pair.add(callerIdentity, nil)
	enclave := pair.add(enclaveIdentity, nil)
	bootstrapBytes, _ := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	statement := &bridge.Signed{Body: []byte("controlled setup statement")}
	quotes := atomic.Int64{}
	allowed := atomic.Bool{}
	allowed.Store(true)
	server, err := NewEnclaveEvidenceServer(&EnclaveEvidenceServerArgs{
		Bootstrap: bootstrapBytes,
		OfflineInput: func(peerId Id) protocol.EnclaveOfflineInput {
			return protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_TAKEN
		},
		Egress:    func(peerId Id) *EnclaveEgressReport { return &EnclaveEgressReport{Mode: EnclaveEgressAuto} },
		Authorize: func(peerId Id) bool { return allowed.Load() && peerId == callerIdentity.sidecarId },
		Quote: func(ctx context.Context, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			quotes.Add(1)
			fresh := sha256.Sum256(nonce)
			return &protocol.EnclaveEvidenceAnswer{Evidence: fresh[:], Keys: keys, SetupStatement: statement}, nil
		},
		Readiness: func() EnclaveReadiness {
			return EnclaveReadiness{HarnessServing: true, CardsTakenOver: true, MailReceiverUp: true, SearchUp: true}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Attach(&SidecarEnv{Ctx: t.Context(), Subprotocol: enclave.subprotocol}); err != nil {
		t.Fatal(err)
	}
	call := func(nonce []byte) ([]byte, error) {
		t.Helper()
		body, err := proto.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		return caller.subprotocol.Call(t.Context(), Id(enclave.clientId), protocol.MessageType_EVIDENCE, body, nil)
	}
	for _, n := range []byte{1, 2} {
		nonce := bytes.Repeat([]byte{n}, DefaultEnclaveFormatSettings().NonceByteCount)
		answer, err := call(nonce)
		if err != nil {
			t.Fatal(err)
		}
		result := &protocol.EnclaveEvidenceResult{}
		if err := proto.Unmarshal(answer, result); err != nil {
			t.Fatal(err)
		}
		quote := sha256.Sum256(nonce)
		if !bytes.Equal(result.GetBootstrap(), bootstrapBytes) || !bytes.Equal(result.GetAnswer().GetEvidence(), quote[:]) ||
			!proto.Equal(result.GetAnswer().GetSetupStatement(), statement) || !proto.Equal(result.GetAnswer().GetKeys(), keys) ||
			!result.GetHarnessServing() || !result.GetCardsTakenOver() || result.GetMailReceiverUp() || result.GetSearchUp() ||
			result.GetOfflineInput() != protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_UNSPECIFIED || result.GetEgress() != nil {
			t.Fatal("the RPC did not return the nonce's evidence with the boot, bound keys and agents' health")
		}
	}
	code := func(err error, want protocol.ErrorCode) {
		t.Helper()
		var refusal *SubprotocolError
		if !errors.As(err, &refusal) || refusal.Code != want {
			t.Fatalf("RPC error = %v, want %s", err, want)
		}
	}
	_, err = call([]byte{1})
	code(err, protocol.ErrorCode_ERR_INVALID_ARGUMENT)
	allowed.Store(false)
	_, err = call(bytes.Repeat([]byte{3}, DefaultEnclaveFormatSettings().NonceByteCount))
	code(err, protocol.ErrorCode_ERR_PERMISSION_DENIED)
	server.Close()
	_, err = call(bytes.Repeat([]byte{4}, DefaultEnclaveFormatSettings().NonceByteCount))
	code(err, protocol.ErrorCode_ERR_UNAVAILABLE)
	if count := quotes.Load(); count != 2 {
		t.Fatalf("the quote interface received %d calls, want 2", count)
	}
}

// The production client of the daemon's signing channel over in-memory pipes, each signature served by the daemon's
// own end of the exchange.
func testEnclaveHostKeyChannel(signer *EnclaveHostKeySigner, settings *EnclaveDaemonSettings) (crypto.Signer, error) {
	return newEnclaveHostKeyClient(func(context.Context) (net.Conn, error) {
		daemonEnd, serverEnd := net.Pipe()
		go func() {
			defer daemonEnd.Close()
			_ = serveEnclaveHostKey(daemonEnd, signer, settings.HostKeySignMaxByteCount)
		}()
		return serverEnd, nil
	}, signer.PublicKey(), settings)
}

// A stand-in for ur ssh-server (SSH-M14-02) on a loopback listener whose host key is channel, a client of the daemon's
// signing channel, so the server holds no private key. It admits any client and opens no session; a client's
// handshake proves the host key alone.
func startTestEnclaveSshServer(channel crypto.Signer) (*EnclaveDaemonService, string, error) {
	hostKey, err := ssh.NewSignerFromSigner(channel)
	if err != nil {
		return nil, "", err
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(hostKey)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serverConn, channels, requests, err := ssh.NewServerConn(conn, config)
			if err != nil {
				conn.Close()
				continue
			}
			go ssh.DiscardRequests(requests)
			go func() {
				for newChannel := range channels {
					_ = newChannel.Reject(ssh.Prohibited, "the stand-in opens no session")
				}
			}()
			go func() {
				_ = serverConn.Wait()
				serverConn.Close()
			}()
		}
	}()
	return &EnclaveDaemonService{
		Done: done,
		Close: func() {
			listener.Close()
			<-done
		},
	}, listener.Addr().String(), nil
}

// Dials the stand-in SSH server and completes a handshake that accepts only the pinned host key.
func testEnclaveSshHandshake(ctx context.Context, address string, pinned ssh.PublicKey) error {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	clientConn, channels, requests, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		User: "agents", HostKeyCallback: ssh.FixedHostKey(pinned), HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
	})
	if err != nil {
		conn.Close()
		return err
	}
	_ = ssh.NewClient(clientConn, channels, requests).Close()
	return nil
}

// A guest's TEE on ATTEST's SEV-SNP test world: each report data it is asked for, signed into the world's report by the
// world's VCEK as /dev/sev-guest would sign it, and recorded.
type testEnclaveSnpQuoter struct {
	world *testSnpWorld

	stateLock   sync.Mutex
	reportDatas [][attestReportDataByteCount]byte
}

// See EnclaveGuestQuoter.
func (self *testEnclaveSnpQuoter) Quote(ctx context.Context, reportData [attestReportDataByteCount]byte) (*EnclaveGuestQuote, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reportDatas = append(self.reportDatas, reportData)
	report := proto.Clone(self.world.report).(*sevpb.Report)
	report.ReportData = slices.Clone(reportData[:])
	evidence, err := testSnpSigned(report)
	if err != nil {
		return nil, err
	}
	return &EnclaveGuestQuote{Provider: enclaveGuestProviderSnp, Evidence: evidence}, nil
}

// The report data asked for so far.
func (self *testEnclaveSnpQuoter) asked() [][attestReportDataByteCount]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reportDatas)
}

// The device behind the broker with its step 6 before its step 7: step 5's answer to the device's own nonce passes
// verify before the bundle is sealed to its P, and a refused answer ends the boot with the broker's refusal.
type testEnclaveVerifyingDevice struct {
	*testEnclaveGuestDevice
	verify func(nonce []byte, answer *protocol.EnclaveEvidenceAnswer) error
}

// See EnclaveGuestBroker.
func (self *testEnclaveVerifyingDevice) Exchange(ctx context.Context, post *protocol.EnclaveVmEvidencePost) (*protocol.EnclaveVmEvidencePoll, error) {
	if 0 < len(post.GetAnswer()) {
		answer := &protocol.EnclaveEvidenceAnswer{}
		if err := proto.Unmarshal(post.GetAnswer(), answer); err != nil {
			return nil, err
		}
		if err := self.verify(self.nonce, answer); err != nil {
			self.t.Errorf("step 6 refused step 5's answer: %v", err)
			return nil, ErrEnclaveGuestBrokerRefused
		}
	}
	return self.testEnclaveGuestDevice.Exchange(ctx, post)
}

// TestEnclaveDaemonServesEvidenceFromBootToStop is ENC-M14-15's first usable path, in one process as ur enclave boot
// runs it: the measured init (EnclaveGuest, ENC-M14-10) reads B from its launch directory, answers the device's nonce
// with a SEV-SNP report, which the device's verifier (ENC-M14-07's EnclaveVerifier, step 6) passes before the bundle is
// sealed to its P, and enrolls, and its join runs the daemon's enclave mode. The sponsor's device calls EVIDENCE over
// the verified peer RPC and reads each answer as step 9 does: B, the report verified by the same verifier for its own
// nonce, B and the keys step 5 bound, the identity its Hello verified, and the role's health, not ready until the cards
// are taken over; an answer replayed for another nonce is refused. It then pins the SSH host key the evidence binds in
// an SSH handshake the daemon signs through its channel. The broker's stop, read from the enclave's own row through the
// broker's route client with the incarnation's credentials (QD-1808), ends the incarnation with its own revocation,
// after which nothing answers. Stand-ins: the TEE (ATTEST's SEV-SNP test world, its reports signed under test roots
// carrying AMD's names, its collateral from a test cache at testAttestNow), the broker's relay and the device behind it,
// the broker's row (a scripted transport under the real client) and the credentials' token, the overlay join, the peer
// rule's reading of the pair's state (TestEnclaveEvidencePeerIsAConsentedMembersDevice reads it on a real Sidecar), the
// logout path, and the role's SSH server, Harness and cards (other tracks build them).
func TestEnclaveDaemonServesEvidenceFromBootToStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	formats := DefaultEnclaveFormatSettings()
	bootstrapBytes, bootstrap := testEnclaveGuestBootstrap(t)
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil {
		t.Fatal(err)
	}
	guestSettings := DefaultEnclaveGuestSettings()
	device := newTestEnclaveGuestDevice(t, bootstrapBytes)
	// the guest's TEE and the device's verifier over the same platform: a provider whose first-form profile pins B's
	// image version and payload root hash, and the AMD chain and collateral its report is checked against
	platform := newTestEnclaveVerifyWorldOf(t, ComputePolicyCpuSnp, bootstrapBytes)
	quoter := &testEnclaveSnpQuoter{world: platform.snp}
	// §11.7's step 6 as the device runs it, on the approval's provider and enclave and the B it made
	attestEvidence := func(nonce []byte, answer *protocol.EnclaveEvidenceAnswer) (*EnclaveVerified, error) {
		return platform.verifier.Verify(ctx, &EnclaveVerifyArgs{
			Approved:  &protocol.EnclaveFields{EnclaveId: enclaveId.Bytes(), Provider: platform.provider.Id},
			Provider:  platform.provider.Id,
			Bootstrap: bootstrapBytes,
			Nonce:     slices.Clone(nonce),
			Answer:    answer,
		})
	}
	var stepSix *EnclaveVerified
	verifyingDevice := &testEnclaveVerifyingDevice{testEnclaveGuestDevice: device, verify: func(nonce []byte, answer *protocol.EnclaveEvidenceAnswer) error {
		verified, err := attestEvidence(nonce, answer)
		if err == nil {
			stepSix = verified
		}
		return err
	}}

	// the network's verified state: the sponsor's untagged device now, the incarnation once step 7 admits it
	pair := newTestRpcPair(t)
	pair.authority = newTestAdmissionAuthority()
	sponsorIdentity := newTestRpcIdentity()
	pair.authority.admit(sponsorIdentity.sidecarId, sponsorIdentity.identitySeed, nil)
	sponsor := pair.add(sponsorIdentity, nil)
	sponsorMemberId := pair.authority.Admission(sponsorIdentity.sidecarId).MemberId

	enrolled := make(chan *SidecarAttestedKeys, 1)
	admitted := make(chan *testRpcSide, 1)
	joining := make(chan struct{})
	cardsTaken := make(chan struct{})
	serving := make(chan struct{})
	sshAddresses := make(chan string, 1)
	liveness := make(chan time.Time, 1)
	lifecycle := atomic.Int32{}
	lifecycle.Store(int32(protocol.EnclaveState_ENCLAVE_STATE_RUNNING))
	// the broker's row of this enclave, which the incarnation reads with its own credentials (QD-1808)
	const brokerAccessToken = "synthetic-compute-token"
	rowTarget := bootstrap.GetBrokerUrl() + "/v1/enclaves/" + EvsKeyId(enclaveId)
	rowReads := atomic.Int32{}
	brokerClient := &http.Client{Transport: testEnclaveClientRoundTrip(func(request *http.Request) (*http.Response, error) {
		rowReads.Add(1)
		if request.Method != http.MethodGet || request.URL.String() != rowTarget ||
			request.Header.Get("Authorization") != "Bearer "+brokerAccessToken ||
			request.Header.Get("DPoP") != "proof GET "+rowTarget+" "+dpopAth(brokerAccessToken) {
			t.Errorf("the lifecycle read %s %s was not the incarnation's own row with its credentials", request.Method, request.URL)
			return nil, errors.New("synthetic broker refusal")
		}
		body, err := proto.Marshal(&protocol.EnclaveView{
			EnclaveId: enclaveId.Bytes(), Incarnation: bootstrap.GetIncarnation(),
			State: protocol.EnclaveState(lifecycle.Load()), Role: bootstrap.GetRole(),
		})
		if err != nil {
			return nil, err
		}
		return testEnclaveClientReply(http.StatusOK, "application/x-protobuf", body), nil
	})}

	var stateLock sync.Mutex
	var daemon *EnclaveDaemon
	var joined *EnclaveGuestJoined
	var signer *EnclaveHostKeySigner
	var registered ed25519.PublicKey
	var events []SupportLogCode
	revocations := 0
	var readinessAtRevoke EnclaveReadiness

	var guest *EnclaveGuest
	guest, err = NewEnclaveGuest(&EnclaveGuestArgs{
		Settings: guestSettings,
		Image:    &EnclaveGuestImage{Version: testEnclaveGuestImageVersion, PayloadRootSha256: testEnclaveGuestPayloadRoot()},
		Launch:   &EnclaveLaunchDirectory{Path: testEnclaveLaunchDirectory(t, bootstrapBytes, nil), Settings: guestSettings},
		Quoter:   quoter,
		Broker: func(*EnclaveGuestBrokerTarget, []byte) (EnclaveGuestBroker, error) {
			return verifyingDevice, nil
		},
		Firewall:     NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: &testEnclaveFirewallSystem{}}),
		TunInterface: "ur-ur",
		// Sidecar.Enroll's stand-in reads the attested keys as the memory keychain would, then erases the credential
		Enroll: func(ctx context.Context, credential *SidecarEnrollCredential) error {
			attested := &SidecarAttestedKeys{
				SidecarId:     credential.AttestedKeys.SidecarId,
				IdentitySeed:  bytes.Clone(credential.AttestedKeys.IdentitySeed),
				ClientKeySeed: bytes.Clone(credential.AttestedKeys.ClientKeySeed),
			}
			credential.Erase()
			enrolled <- attested
			return nil
		},
		// ur enclave boot's join (runUrEnclaveDaemon): the daemon's enclave mode in the same process
		Join: func(ctx context.Context, guestJoined *EnclaveGuestJoined) error {
			var enclave *testRpcSide
			select {
			case enclave = <-admitted:
			case <-ctx.Done():
				return ctx.Err()
			}
			// ur enclave boot builds the reader at join, from B and the enrolled identity (Sidecar.EnclaveIncarnationLifecycle)
			readLifecycle, err := newEnclaveIncarnationLifecycle(guestJoined.Bootstrap, brokerClient,
				&testComputeCredentials{tokens: []string{brokerAccessToken}}, DefaultSidecarSettings(), newTestEnvelopeClock(), nil)
			if err != nil {
				return err
			}
			settings := DefaultEnclaveDaemonSettings()
			running, err := NewEnclaveDaemon(&EnclaveDaemonArgs{
				Joined: guestJoined, Formats: formats, Settings: settings,
				Clock: testEnclaveDaemonClock{liveness: liveness},
				Support: testEnclaveDaemonSupport(func(code SupportLogCode, fields ...SupportLogField) {
					stateLock.Lock()
					events = append(events, code)
					stateLock.Unlock()
					if code == SupportLogCodeEnclaveDaemonServing {
						close(serving)
					}
				}),
				JoinNetwork: func(context.Context) (netip.Addr, error) {
					return netip.MustParseAddr("192.0.2.10"), nil
				},
				// Sidecar.AddComponent's attach on the running client generation, which ends when the daemon removes it
				AttachEvidence: func(server *EnclaveEvidenceServer) (func(), error) {
					generation, end := context.WithCancel(ctx)
					if err := server.Attach(&SidecarEnv{Ctx: generation, Subprotocol: enclave.subprotocol}); err != nil {
						end()
						return nil, err
					}
					return end, nil
				},
				Quote: guest.Evidence,
				// Sidecar.EnclaveEvidencePeer's reading over the pair's state: a standing, untagged member device
				AuthorizeEvidence: func(peerId Id) bool {
					admission := pair.authority.Admission(peerId)
					return admission != nil && admission.Row.GetRevokedAt() == 0 && admission.Row.GetParkedAt() == 0 &&
						admission.MemberId != (Id{}) && len(admission.TagIds) == 0 && !admission.Ephemeral &&
						!admission.hasCapability(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
				},
				// the logout path's stand-in, which signs the incarnation's own SidecarRevoke
				Logout: func(context.Context) error {
					stateLock.Lock()
					defer stateLock.Unlock()
					revocations++
					readinessAtRevoke = daemon.Readiness()
					return nil
				},
				Lifecycle: readLifecycle,
				Agents: &EnclaveDaemonAgents{
					ReadSettings: func(context.Context) (*EnclaveDaemonSponsorSettings, error) {
						return &EnclaveDaemonSponsorSettings{Enclave: &EnclaveSettingsFile{Role: "agents"}, Harness: &MemberHarnessConfigRead{}}, nil
					},
					RegisterHostKey: func(_ context.Context, public ed25519.PublicKey) error {
						stateLock.Lock()
						defer stateLock.Unlock()
						registered = bytes.Clone(public)
						return nil
					},
					StartSSH: func(_ context.Context, _ netip.Addr, hostKey *EnclaveHostKeySigner) (*EnclaveDaemonService, error) {
						stateLock.Lock()
						signer = hostKey
						stateLock.Unlock()
						channel, err := testEnclaveHostKeyChannel(hostKey, settings)
						if err != nil {
							return nil, err
						}
						service, address, err := startTestEnclaveSshServer(channel)
						if err != nil {
							return nil, err
						}
						sshAddresses <- address
						return service, nil
					},
					StartHarness: func(context.Context, netip.Addr, func(context.Context) (*EnclaveDaemonSponsorSettings, error)) (*EnclaveDaemonService, error) {
						done := make(chan struct{})
						return &EnclaveDaemonService{Done: done, Close: sync.OnceFunc(func() { close(done) })}, nil
					},
					TakeOverCards: func(ctx context.Context) error {
						close(joining)
						select {
						case <-cardsTaken:
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					},
				},
			})
			if err != nil {
				return err
			}
			stateLock.Lock()
			daemon, joined = running, guestJoined
			stateLock.Unlock()
			return running.Run(ctx)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	booted := make(chan error, 1)
	go func() {
		booted <- guest.Boot(ctx)
	}()
	await := func(what string, ready <-chan struct{}) {
		t.Helper()
		select {
		case <-ready:
		case err := <-booted:
			t.Fatalf("the boot ended before %s: %v", what, err)
		case <-ctx.Done():
			t.Fatalf("no %s", what)
		}
	}

	var attested *SidecarAttestedKeys
	select {
	case attested = <-enrolled:
	case err := <-booted:
		t.Fatalf("the boot ended before enrolling: %v", err)
	case <-ctx.Done():
		t.Fatal("no enrollment")
	}
	// step 6 passed step 5's report before anything was sealed: the keys it verified are the answer's, the identity
	// that enrolled is the one they bind, and the pass names this incarnation and the platform's chip
	// the identity key is a double key, which the keys name by its 32-byte hash (QD-1736)
	enrolledIdentity, err := bridge.NewSigningKey(attested.IdentitySeed)
	if err != nil {
		t.Fatal(err)
	}
	enrolledKeySha256 := bridge.SigningKeyHash(enrolledIdentity.PublicKey())
	switch {
	case stepSix == nil:
		t.Fatal("no step 6 before the bundle")
	case !proto.Equal(stepSix.Keys, device.answer.GetKeys()):
		t.Fatal("step 6 verified other keys than step 5's answer")
	case !bytes.Equal(stepSix.Keys.GetIdentityPublicKey(), enrolledKeySha256[:]):
		t.Fatal("the identity that enrolled is not the one step 6 verified")
	case stepSix.Result.GetInstanceId() != EnclaveIncarnationInstanceId(bootstrap) || stepSix.Result.GetCpu() != ComputePolicyCpuSnp ||
		stepSix.ChipKind != ComputePolicyChipAmdChipId || stepSix.ChipId != hex.EncodeToString(platform.snp.chipId[:]):
		t.Fatalf("step 6's result %v, chip %s %s", stepSix.Result, stepSix.ChipKind, stepSix.ChipId)
	}
	// step 7's admission of the attested identity: capability bit 3 under its sponsor, tag:enclave and its own tag
	pair.authority.admit(attested.SidecarId, attested.IdentitySeed, func(admission *AclSidecar) {
		admission.Row.MemberId = sponsorMemberId.Bytes()
		admission.Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
		admission.Row.TagIds = [][]byte{EnclaveTagAtom().Bytes(), EnclaveIdTagAtom(enclaveId).Bytes()}
		admission.MemberId = Id{}
		admission.TagIds = []Id{EnclaveTagAtom(), EnclaveIdTagAtom(enclaveId)}
	})
	enclave := pair.add(&testRpcIdentity{
		sidecarId: attested.SidecarId, identitySeed: attested.IdentitySeed, clientKeySeed: attested.ClientKeySeed,
		generation: 1, store: newTestMemoryStore(),
	}, nil)
	admitted <- enclave

	call := func(nonce []byte) (*protocol.EnclaveEvidenceResult, error) {
		t.Helper()
		body, err := proto.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		answer, err := sponsor.subprotocol.Call(ctx, Id(enclave.clientId), protocol.MessageType_EVIDENCE, body, nil)
		if err != nil {
			return nil, err
		}
		result := &protocol.EnclaveEvidenceResult{}
		if err := proto.Unmarshal(answer, result); err != nil {
			t.Fatal(err)
		}
		return result, nil
	}
	// step 9's reading of an answer: this B; a report the device's verifier passes for this nonce, the B it made and
	// the keys the answer carries, which are the keys step 6 verified and the bundle was sealed to; and the identity
	// the RPC's Hello verified for the peer
	verify := func(nonce []byte, result *protocol.EnclaveEvidenceResult) {
		t.Helper()
		if _, err := CheckEnclaveEvidenceResult(result, formats); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(result.GetBootstrap(), bootstrapBytes) {
			t.Fatal("the answer carries another B")
		}
		verified, err := attestEvidence(nonce, result.GetAnswer())
		if err != nil {
			t.Fatalf("step 9's evidence: %v", err)
		}
		peer, ok := sponsor.subprotocol.PeerIdentity(Id(enclave.clientId))
		// the keys bind the identity key by its hash, bridge.SigningKeyHash, as the admission row holds it
		var peerKeySha256 [bridge.SigningKeyHashSize]byte
		if ok {
			peerKeySha256 = bridge.SigningKeyHash(peer.IdentityPublicKey)
		}
		switch {
		case !proto.Equal(verified.Keys, stepSix.Keys) || verified.KeysSha256 != stepSix.KeysSha256:
			t.Fatal("the answer binds other keys than step 6 verified")
		case verified.Result.GetInstanceId() != EnclaveIncarnationInstanceId(bootstrap) || verified.ChipId != stepSix.ChipId:
			t.Fatalf("the answer's pass %v on chip %s", verified.Result, verified.ChipId)
		case platform.attest.Passes().Len() != 0:
			t.Fatal("the verifier kept a pass")
		case !ok || peer.SidecarId != attested.SidecarId || !bytes.Equal(peerKeySha256[:], verified.Keys.GetIdentityPublicKey()):
			t.Fatal("the answer binds another identity than the peer the RPC verified")
		}
	}

	// joining: SSH and Harness serve but the cards are not taken over, so step 9 would ask again
	await("the role's start", joining)
	nonce := bytes.Repeat([]byte{0x31}, formats.NonceByteCount)
	result, err := call(nonce)
	if err != nil {
		t.Fatal(err)
	}
	verify(nonce, result)
	if !result.GetHarnessServing() || result.GetCardsTakenOver() || result.GetMailReceiverUp() || result.GetSearchUp() {
		t.Fatalf("health while joining: %v", result)
	}
	close(cardsTaken)
	await("serving", serving)
	nonce = bytes.Repeat([]byte{0x32}, formats.NonceByteCount)
	if result, err = call(nonce); err != nil {
		t.Fatal(err)
	}
	verify(nonce, result)
	if !result.GetHarnessServing() || !result.GetCardsTakenOver() || result.GetMailReceiverUp() || result.GetSearchUp() {
		t.Fatalf("health when serving: %v", result)
	}
	_, err = call(nonce)
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_INVALID_ARGUMENT {
		t.Fatalf("a nonce answered twice: %v", err)
	}
	// a captured answer replayed for the device's next nonce fails step 9: its report data is over the old nonce
	replayNonce := bytes.Repeat([]byte{0x34}, formats.NonceByteCount)
	if _, err := attestEvidence(replayNonce, result.GetAnswer()); EnclaveVerifyCheckOf(err) != EnclaveVerifyCheckAttest {
		t.Fatalf("an answer replayed for another nonce: %v", err)
	}

	// the SSH host key the evidence binds is the one the daemon registered and the one its SSH server proves
	sshHostKey := result.GetAnswer().GetKeys().GetSshHostPublicKey()
	stateLock.Lock()
	registeredKey := registered
	stateLock.Unlock()
	if !bytes.Equal(registeredKey, sshHostKey) {
		t.Fatal("the daemon registered another SSH host key than its evidence binds")
	}
	pinned, err := ssh.NewPublicKey(ed25519.PublicKey(sshHostKey))
	if err != nil {
		t.Fatal(err)
	}
	address := <-sshAddresses
	if err := testEnclaveSshHandshake(ctx, address, pinned); err != nil {
		t.Fatalf("an SSH handshake pinned to the evidence's host key: %v", err)
	}
	otherSeed := sha256.Sum256([]byte("another SSH host key"))
	other, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(otherSeed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := testEnclaveSshHandshake(ctx, address, other); err == nil {
		t.Fatal("a client pinning another host key completed the handshake")
	}

	// the broker's stop: the next liveness reading of the incarnation's own row sees stopping, and the incarnation
	// revokes itself and ends
	readsBeforeStop := rowReads.Load()
	lifecycle.Store(int32(protocol.EnclaveState_ENCLAVE_STATE_STOPPING))
	liveness <- time.Time{}
	select {
	case err := <-booted:
		if err != nil {
			t.Fatalf("the boot after its stop: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the stop did not end the boot")
	}
	_, err = call(bytes.Repeat([]byte{0x33}, formats.NonceByteCount))
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_UNAVAILABLE && code != protocol.ErrorCode_ERR_UNIMPLEMENTED {
		t.Fatalf("EVIDENCE after the stop: %v", err)
	}
	if asked := len(quoter.asked()); asked != 3 {
		t.Fatalf("%d quotes, want step 5's and the two answered nonces'", asked)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	if revocations != 1 || readinessAtRevoke != (EnclaveReadiness{}) {
		t.Fatalf("%d revocations, readiness at the revocation %+v", revocations, readinessAtRevoke)
	}
	if rowReads.Load() != readsBeforeStop+1 {
		t.Fatalf("the stop took %d reads of the broker's row, want the one after it", rowReads.Load()-readsBeforeStop)
	}
	if !slices.Equal(events, []SupportLogCode{SupportLogCodeEnclaveDaemonServing, SupportLogCodeEnclaveDaemonRevoked}) {
		t.Fatalf("support events %v", events)
	}
	if daemon.Readiness() != (EnclaveReadiness{}) {
		t.Fatal("readiness after the stop")
	}
	if !bytes.Equal(joined.SshHostKey, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("the boot's copy of the SSH host key was kept")
	}
	if _, err := signer.sign([]byte("a transcript after the stop")); !errors.Is(err, ErrEnclaveDaemonUnavailable) {
		t.Fatalf("the host key signed after the stop: %v", err)
	}
}

// An ordinary evidence server may never silently become an as-offered
// room. Only a selected guest quoter may return key-only health.
func TestEnclaveRoomHealthUsesAuthenticatedPeer(t *testing.T) {
	pair, _, source, target := newTestAdmissionPair(t)
	caller := pair.add(source, nil)
	enclave := pair.add(target, nil)
	bootstrap, _ := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	server, err := NewEnclaveEvidenceServer(&EnclaveEvidenceServerArgs{Bootstrap: bootstrap, room: true,
		Authorize: func(id Id) bool { return id == source.sidecarId },
		Quote: func(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error) {
			return &protocol.EnclaveEvidenceAnswer{Keys: keys}, nil
		},
		Readiness: func() EnclaveReadiness {
			return EnclaveReadiness{HarnessServing: true, CardsTakenOver: true, MailReceiverUp: true, SearchUp: true}
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Attach(&SidecarEnv{Ctx: t.Context(), Subprotocol: enclave.subprotocol}); err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: bytes.Repeat([]byte{1}, DefaultEnclaveFormatSettings().NonceByteCount)})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := caller.subprotocol.Call(t.Context(), Id(enclave.clientId), protocol.MessageType_EVIDENCE, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	result := &protocol.EnclaveEvidenceResult{}
	if !enclaveReadCanonical(answer, result) || !bytes.Equal(result.Bootstrap, bootstrap) || !proto.Equal(result.Answer.GetKeys(), keys) ||
		!enclaveRoomAnswer(result.Answer, false) || !result.HarnessServing || !result.CardsTakenOver || result.MailReceiverUp || result.SearchUp {
		t.Fatal("cross-role or unverifiable key-only response")
	}
	if _, err := CheckEnclaveEvidenceResult(result, DefaultEnclaveFormatSettings()); err == nil {
		t.Fatal("as-offered health passed as a TEE result")
	}
}
