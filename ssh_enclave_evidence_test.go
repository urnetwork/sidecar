//go:build !ios_extension && !sidecar_http && !js

// The in-process attestation fixtures use signed synthetic CPU evidence.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Keys travel on the provisioning exchange only. A session has different
// report data and shares the daemon's lifetime nonce bound.
func TestSshEvidenceSessionBound(t *testing.T) {
	quoter := &testEnclaveGuestQuoter{}
	guest, _, closeGuest := testEnclaveGuestAtPoll(t, quoter, DefaultEnclaveGuestSettings())
	defer closeGuest()
	exchange := []byte("synthetic negotiated exchange")
	nonce := bytes.Repeat([]byte{0x32}, guest.settings.Formats.NonceByteCount)
	for _, invalid := range [][]byte{nil, {}, nonce[:len(nonce)-1], make([]byte, len(nonce))} {
		if _, err := guest.quoteEvidence(t.Context(), invalid, exchange); err == nil {
			t.Fatal("accepted a missing or malformed challenge")
		}
	}
	answer, err := guest.quoteEvidence(t.Context(), nonce, exchange)
	if err != nil {
		t.Fatal(err)
	}
	want, err := AttestReportDataEnclaveSession(nonce, exchange)
	if err != nil || answer.Keys != nil || !bytes.HasSuffix(answer.Evidence, want[:]) {
		t.Fatal("guest did not bind the exchange or released provisioning keys")
	}
	if _, err := guest.quoteEvidence(t.Context(), nonce, exchange); err == nil {
		t.Fatal("accepted a repeated nonce")
	}
	if _, err := guest.Evidence(t.Context(), nonce); err == nil {
		t.Fatal("answered an attach nonce on the provisioning protocol")
	}
}

func TestSshEvidenceCanonicalAnswer(t *testing.T) {
	limits := DefaultEnclaveFormatSettings()
	limits.EvidenceMaxByteCount = 8
	encode := func(message *protocol.EnclaveEvidenceAnswer) []byte {
		t.Helper()
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	good := encode(&protocol.EnclaveEvidenceAnswer{Evidence: []byte("quote")})
	if _, err := sshEnclaveEvidenceAnswer(good, limits); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		nil, {10, 0}, {10, 0x81, 0, 'x'}, append(bytes.Clone(good), good...), append(bytes.Clone(good), 0x78, 0x01),
		encode(&protocol.EnclaveEvidenceAnswer{Evidence: []byte("quote"), Keys: &protocol.EnclavePublicKeys{}}),
		encode(&protocol.EnclaveEvidenceAnswer{Evidence: []byte("quote"), EventLog: []byte("x")}),
		encode(&protocol.EnclaveEvidenceAnswer{Evidence: bytes.Repeat([]byte("x"), 9)}),
		encode(&protocol.EnclaveEvidenceAnswer{Evidence: []byte("x"), CertificateTable: bytes.Repeat([]byte("x"), 9)}),
	} {
		if _, err := sshEnclaveEvidenceAnswer(bad, limits); err == nil {
			t.Fatal("malformed or oversized evidence reached the verifier")
		}
	}
}

func TestSshEnclaveSessionVerifier(t *testing.T) {
	for _, cpu := range []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp} {
		world := newTestEnclaveVerifyWorld(t, cpu)
		world.provider.Schemes = append(world.provider.Schemes, ComputePolicySchemeEnclaveSession)
		initial := world.args(world.evidence(world.nonce, world.bootstrap, world.keys, nil))
		verified, err := world.verifier.Verify(t.Context(), initial)
		if err != nil {
			t.Fatal(err)
		}
		bootstrap := verified.Bootstrap
		host := &sshEnclaveInstance{network: recordIdOf(bootstrap.GetNetworkId()), device: NewId(), id: recordIdOf(bootstrap.GetEnclaveId()),
			incarnation: bootstrap.GetIncarnation(), bootstrap: world.bootstrap, keys: verified.Keys, result: verified.Result}
		exchange := []byte("a synthetic exchange hash")
		nonce := bytes.Repeat([]byte{0x35}, len(world.nonce))
		report, err := AttestReportDataEnclaveSession(nonce, exchange)
		if err != nil {
			t.Fatal(err)
		}
		var evidence []byte
		if cpu == ComputePolicyCpuTdx {
			world.tdx.body.reportData = report
			evidence = world.tdx.quote(4)
		} else {
			world.snp.report.ReportData = report[:]
			evidence = world.snp.raw()
		}
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveEvidenceAnswer{Evidence: evidence})
		if err != nil {
			t.Fatal(err)
		}
		wrong := *host
		wrong.incarnation++
		if world.verifier.verifySshSession(t.Context(), &wrong, nonce, exchange, wire) == nil ||
			world.verifier.verifySshSession(t.Context(), host, nonce, []byte("other exchange"), wire) == nil ||
			world.verifier.verifySshSession(t.Context(), host, world.nonce, exchange, wire) == nil {
			t.Fatal("accepted another exchange, incarnation or provisioning nonce")
		}
		if err := world.verifier.verifySshSession(t.Context(), host, nonce, exchange, wire); err != nil {
			t.Fatalf("%s failed its fresh attach: %v", cpu, err)
		}
		if world.verifier.verifySshSession(t.Context(), host, nonce, exchange, wire) == nil ||
			world.attest.Pass(host.result.GetProvider(), host.result.GetInstanceId(), sha256.Sum256(exchange)) != nil {
			t.Fatal("retained a session pass or accepted a replay")
		}
	}
}
