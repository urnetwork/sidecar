//go:build sidecar_testhooks

package computetest

// CTEST-M12-04's tests that plant stand-ins for the handlers INFER and ATTEST have not landed (POST /v1/infer's stream,
// GET /v1/tunnel's relay) through computeservice's sidecar_testhooks seam, behind the whole guard: the envelope a call
// carries and the chunks its stream answers reach CC1 alone, never a log, a metric or a store, and the stream's flushes
// pass through the capture; the tunnel's bytes, which the capture's wrapper cannot hijack, are captured at the relay,
// both ways. Each stand-in stands for its area's handler only until that lands; the areas then run their own flows
// under ComputePrivacyScenario.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The stand-ins answer the admission's stores, so the harness reads the abuse hold's projection in CC3.
const testPrivacyPlanted = true

// How long a test waits on a stand-in before it fails rather than hangs: a bound on a failure, never an ordering.
var testPrivacyHangGuard = sidecartest.Scaled(60 * time.Second)

// Fails unless every finding of needle is in CC1's handler items and there is at least one: the capture read the
// bytes in transit, so the scan that found none of them elsewhere looked.
func requireTestPrivacyInTransitOnly(t *testing.T, findings []*sidecartest.PrivacyFinding, needle string) {
	t.Helper()
	count := 0
	for _, finding := range findings {
		if finding.Needle != needle {
			continue
		}
		count += 1
		if finding.Class != sidecartest.PrivacyClassHandler {
			t.Errorf("%s is kept or logged: %s", needle, finding)
		}
	}
	if count == 0 {
		t.Errorf("%s never reached CC1, so the scan has not looked at it", needle)
	}
}

// The other findings than needles', which a passing scan has none of.
func testPrivacyOtherFindings(findings []*sidecartest.PrivacyFinding, needles ...string) []*sidecartest.PrivacyFinding {
	others := []*sidecartest.PrivacyFinding{}
	for _, finding := range findings {
		known := false
		for _, needle := range needles {
			if finding.Needle == needle {
				known = true
			}
		}
		if !known {
			others = append(others, finding)
		}
	}
	return others
}

// A TEE call's envelope through a stand-in of POST /v1/infer, which reads it whole and streams sealed chunks back, the
// second only once the client holds the first, so a flush the capture held back would stall it; the line names the
// call's operation key alone. The envelope and every chunk reach CC1 and nothing the servers keep or log: the log scan
// for envelope or body bytes.
func TestComputeEnvelopeBytesAreInNoLog(t *testing.T) {
	envelopeRead := make(chan []byte, 1)
	firstSeen := make(chan struct{})
	opKey := sidecar.NewId()
	chunks := [][]byte{}
	privacy := NewComputePrivacy(nil)
	for range 3 {
		chunk := testPrivacySeal(t, []byte(privacy.CanaryText(ComputeCanaryOutput)))
		chunks = append(chunks, chunk)
	}
	handler := func(request *computeservice.ComputeRequest) {
		body, ok := request.ReadBody()
		if !ok {
			return
		}
		envelopeRead <- body
		request.NoteRowIds(opKey)
		stream, ok := request.Stream()
		if !ok {
			return
		}
		for index, chunk := range chunks {
			if err := stream.Send("chunk", []byte(hex.EncodeToString(chunk))); err != nil {
				return
			}
			if index == 0 {
				select {
				case <-firstSeen:
				case <-request.Ctx.Done():
					return
				}
			}
		}
		stream.Close()
	}
	broker, err := privacy.NewBroker(&BrokerArgs{Handlers: map[string]computeservice.ComputeHandler{computeservice.ComputeRouteInfer: handler}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Stop)
	network, err := broker.AddNetwork("a", 0)
	if err != nil {
		t.Fatal(err)
	}
	laptop, err := network.AddSidecar(&BrokerSidecarArgs{Label: "laptop", TagLabels: []string{"ci"}})
	if err != nil {
		t.Fatal(err)
	}

	testBrokerPlacementSnapshot(t, broker, network)
	envelope, _ := testPrivacyEnvelope(t, privacy)
	privacy.ForbidKept("compute envelope", envelope)
	privacy.Forbid("compute envelope in transit", envelope)
	for index, chunk := range chunks {
		privacy.ForbidKept(fmt.Sprintf("compute chunk %d", index), chunk)
		privacy.Forbid(fmt.Sprintf("compute chunk %d in transit", index), chunk)
	}

	ctx, cancel := context.WithTimeout(context.Background(), testPrivacyHangGuard)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, broker.Url()+"/v1/infer", bytes.NewReader(envelope))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+laptop.Token())
	response, err := broker.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("answered %d %q", response.StatusCode, body)
	}
	reader := bufio.NewReader(response.Body)
	received := []string{}
	for len(received) < len(chunks) {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("the stream ended after %d chunks: %v", len(received), err)
		}
		data, found := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "data: ")
		if !found {
			continue
		}
		received = append(received, data)
		if len(received) == 1 {
			close(firstSeen)
		}
	}
	for index, chunk := range chunks {
		if received[index] != hex.EncodeToString(chunk) {
			t.Fatalf("chunk %d arrived as %q", index, received[index])
		}
	}
	io.Copy(io.Discard, reader)
	if read := <-envelopeRead; !bytes.Equal(read, envelope) {
		t.Fatal("the stand-in read another envelope")
	}

	broker.Engine().Drain()
	lines := broker.ServiceLog().Lines()
	if len(lines) != 1 || lines[0].Route != computeservice.ComputeRouteInfer || len(lines[0].RowIds) != 1 || lines[0].RowIds[0] != opKey {
		t.Fatalf("the service log: %+v", lines)
	}
	findings := privacy.Scan()
	requireTestPrivacyInTransitOnly(t, findings, "compute envelope in transit")
	for index := range chunks {
		requireTestPrivacyInTransitOnly(t, findings, fmt.Sprintf("compute chunk %d in transit", index))
	}
	inTransit := []string{"compute envelope in transit"}
	for index := range chunks {
		inTransit = append(inTransit, fmt.Sprintf("compute chunk %d in transit", index))
	}
	for _, finding := range testPrivacyOtherFindings(findings, inTransit...) {
		t.Errorf("%s", finding)
	}
	storeFindings, err := privacy.CheckStores(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range storeFindings {
		t.Error(finding)
	}
}

// The tunnel's WebSocket hijacks its connection, which PrivacyCapture.WrapHandler cannot pass on, so the harness takes
// it to a stand-in of ATTEST's relay unwrapped and captures it at the relay: the device's bytes, those the server had
// read past the request's head included, and the relay's answer, each in CC1 and in nothing the servers keep or log;
// its line records the switch, 101, and no byte relayed.
func TestComputeTunnelIsCapturedAtTheRelay(t *testing.T) {
	privacy := NewComputePrivacy(nil)
	deviceBytes := testPrivacySeal(t, []byte(privacy.CanaryText(ComputeCanaryPrompt)))
	providerBytes := testPrivacySeal(t, []byte(privacy.CanaryText(ComputeCanaryOutput)))
	relayed := make(chan []byte, 1)
	handler := func(request *computeservice.ComputeRequest) {
		conn, readWriter, err := request.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		readWriter.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ur-relay\r\n\r\n")
		readWriter.Flush()
		read := make([]byte, len(deviceBytes))
		if _, err := io.ReadFull(readWriter, read); err != nil {
			relayed <- nil
			return
		}
		relayed <- read
		readWriter.Write(providerBytes)
		readWriter.Flush()
		// the device closes once it holds the answer
		io.Copy(io.Discard, readWriter)
	}
	broker, err := privacy.NewBroker(&BrokerArgs{Handlers: map[string]computeservice.ComputeHandler{computeservice.ComputeRouteTunnel: handler}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(broker.Stop)
	network, err := broker.AddNetwork("a", 0)
	if err != nil {
		t.Fatal(err)
	}
	laptop, err := network.AddSidecar(&BrokerSidecarArgs{Label: "laptop", TagLabels: []string{"ci"}})
	if err != nil {
		t.Fatal(err)
	}
	privacy.ForbidKept("tunnel device bytes", deviceBytes)
	privacy.ForbidKept("tunnel relay bytes", providerBytes)
	privacy.Forbid("tunnel device bytes in transit", deviceBytes)
	privacy.Forbid("tunnel relay bytes in transit", providerBytes)

	brokerUrl, err := url.Parse(broker.Url())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testPrivacyHangGuard)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", brokerUrl.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	// the device's first bytes ride behind the request's head, so the server has read them before the hijack
	head := fmt.Sprintf("GET /v1/tunnel HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: ur-relay\r\n\r\n", brokerUrl.Host, laptop.Token())
	if _, err := conn.Write(append([]byte(head), deviceBytes...)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("answered %d", response.StatusCode)
	}
	answer := make([]byte, len(providerBytes))
	if _, err := io.ReadFull(reader, answer); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(answer, providerBytes) {
		t.Fatal("the relay answered other bytes")
	}
	if read := <-relayed; !bytes.Equal(read, deviceBytes) {
		t.Fatal("the relay read other bytes")
	}
	conn.Close()

	// the engine finishes the hijacked request once its handler returns, which the device's close lets it do
	broker.Engine().Drain()
	lines := broker.ServiceLog().Lines()
	if len(lines) != 1 || lines[0].Route != computeservice.ComputeRouteTunnel || lines[0].Status != http.StatusSwitchingProtocols || len(lines[0].RowIds) != 0 {
		t.Fatalf("the service log: %+v", lines)
	}
	findings := privacy.Scan()
	requireTestPrivacyInTransitOnly(t, findings, "tunnel device bytes in transit")
	requireTestPrivacyInTransitOnly(t, findings, "tunnel relay bytes in transit")
	for _, finding := range testPrivacyOtherFindings(findings, "tunnel device bytes in transit", "tunnel relay bytes in transit") {
		t.Errorf("%s", finding)
	}
}
