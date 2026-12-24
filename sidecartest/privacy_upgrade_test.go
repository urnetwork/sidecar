// The capture of upgraded connections (privacy_upgrade.go), against connect's own framed stream and gorilla's
// WebSocket: each message is taken whole and once, whichever way the connection carries it.

package sidecartest

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
)

// The longest message the test's connections take, as connect's framer needs one named.
const testUpgradeMessageByteCount = 32 * 1024

// Takes the upgrade that r asks for as server's connect handler does, on either carrier, and hands serve the connection.
func testUpgradeHandler(t *testing.T, serve func(conn connect.H1MessageConn)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := http.Header{}
		if connect.TransportDelayH1Offered(r) {
			answer = connect.TransportDelayH1AcceptHeader()
		}
		var conn connect.H1MessageConn
		if connect.IsFramedUpgrade(r, connect.H1FramerProtocol) {
			upgraded, err := connect.AcceptFramedUpgradeWithHeader(w, r, connect.H1FramerProtocol, 5*time.Second, answer)
			if err != nil {
				t.Errorf("accept a framed upgrade: %v", err)
				return
			}
			framed, err := connect.NewFramedMessageConn(upgraded, connect.H1FramerProtocol, testUpgradeMessageByteCount, nil)
			if err != nil {
				t.Errorf("frame the connection: %v", err)
				return
			}
			conn = framed
		} else {
			upgraded, err := (&websocket.Upgrader{}).Upgrade(w, r, answer)
			if err != nil {
				t.Errorf("upgrade to a WebSocket: %v", err)
				return
			}
			conn = upgraded
		}
		defer conn.Close()
		if delayed, ok := connect.NewTransportDelayH1PeerConn(conn, connect.Id{}); ok {
			conn = delayed
		}
		serve(conn)
	})
}

// A client's connection to origin on one carrier, with connect's delay header where delayed.
func dialTestUpgrade(t *testing.T, origin string, framed bool, delayed bool, header http.Header) connect.H1MessageConn {
	t.Helper()
	header = header.Clone()
	if delayed {
		header.Set("Sec-WebSocket-Protocol", connect.TransportDelayH1Subprotocol)
	}
	conn, err := connect.DialH1Messages(t.Context(), "ws"+strings.TrimPrefix(origin, "http"), header, &websocket.Dialer{HandshakeTimeout: 10 * time.Second},
		connect.H1FramerProtocol, testUpgradeMessageByteCount, framed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, isFramed := conn.(*connect.FramedMessageConn); isFramed != framed {
		t.Fatalf("the connection is framed %t, want %t", isFramed, framed)
	}
	if delayed {
		peer, ok := connect.NewTransportDelayH1PeerConn(conn, connect.Id{})
		if !ok {
			t.Fatal("the connection agreed to no delay header")
		}
		conn = peer
	}
	return conn
}

// A by-client token as api mints one, whose signature nobody here checks.
func testClientToken(clientId connect.Id) string {
	parts := []string{`{"alg":"HS256","typ":"JWT"}`, `{"client_id":"` + clientId.String() + `"}`, "a synthetic signature nobody checks"}
	for index, part := range parts {
		parts[index] = base64.RawURLEncoding.EncodeToString([]byte(part))
	}
	return strings.Join(parts, ".")
}

func testTransferFrame(t *testing.T, path *protocol.TransferPath, sealed []byte) []byte {
	t.Helper()
	frame, err := proto.Marshal(&protocol.TransferFrame{TransferPath: path, EncryptedTransferFrame: sealed})
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

// A frame from ControlId that carries one message of connect's.
func testControlFrame(t *testing.T, clientId connect.Id, message proto.Message) []byte {
	t.Helper()
	inner, err := connect.ToFrame(message, connect.DefaultProtocolVersion)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := proto.Marshal(&protocol.TransferFrame{
		TransferPath: &protocol.TransferPath{SourceId: connect.ControlId.Bytes(), DestinationId: clientId.Bytes()},
		Pack:         &protocol.Pack{Frames: []*protocol.Frame{inner}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

// On each carrier: a client's sealed frames are taken as it sends them, one that skipped its seal is a finding, what the
// exchange passes on from another client is not taken twice, and ControlId's own frame is. A keepalive is no frame.
func TestPrivacyExchangeTakesEachFrameOnce(t *testing.T) {
	for _, carrier := range []struct {
		name    string
		framed  bool
		delayed bool
	}{
		{name: "WebSocket"}, {name: "WebSocket with delays", delayed: true},
		{name: "framed", framed: true}, {name: "framed with delays", framed: true, delayed: true},
	} {
		clientId, peerId, streamId := connect.NewId(), connect.NewId(), connect.NewId()
		capture := NewPrivacyCapture()
		canary := capture.CanaryText("note")
		sealed := bytes.Repeat([]byte("sealed "), 3000)
		relayed := testTransferFrame(t, &protocol.TransferPath{SourceId: peerId.Bytes()}, sealed)
		control := plaintextFrame(t, clientId, "the platform's words")
		streams := testControlFrame(t, clientId, &protocol.StreamReset{})
		sent := [][]byte{
			testTransferFrame(t, &protocol.TransferPath{DestinationId: peerId.Bytes()}, sealed),
			{},
			testTransferFrame(t, &protocol.TransferPath{StreamId: streamId.Bytes()}, sealed),
			plaintextFrame(t, connect.ControlId, "for the platform to read"),
			plaintextFrame(t, peerId, canary),
		}
		took, served := make(chan []byte, len(sent)), make(chan struct{})
		server := httptest.NewServer(capture.WrapExchange("exchange", testUpgradeHandler(t, func(conn connect.H1MessageConn) {
			defer close(served)
			defer close(took)
			for range sent {
				_, message, err := conn.ReadMessage()
				if err != nil {
					t.Errorf("%s: read a message: %v", carrier.name, err)
					return
				}
				took <- message
			}
			for _, message := range [][]byte{relayed, control, streams} {
				if err := conn.WriteMessage(websocket.BinaryMessage, message); err != nil {
					t.Errorf("%s: write a message: %v", carrier.name, err)
				}
			}
			// until the client has read both and gone
			conn.ReadMessage()
		}), func(byJwt *connect.ByJwt) {
			t.Errorf("%s: a client its request named signed in by message as %s", carrier.name, byJwt.ClientId)
		}))
		conn := dialTestUpgrade(t, server.URL, carrier.framed, carrier.delayed, http.Header{"Authorization": []string{"Bearer " + testClientToken(clientId)}})
		for _, message := range sent {
			if err := conn.WriteMessage(websocket.BinaryMessage, message); err != nil {
				t.Fatal(err)
			}
			if got := <-took; !bytes.Equal(got, message) {
				t.Errorf("%s: the handler read %d bytes of a message of %d", carrier.name, len(got), len(message))
			}
		}
		for _, want := range [][]byte{relayed, control, streams} {
			if _, got, err := conn.ReadMessage(); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s: the client read %d bytes, want %d: %v", carrier.name, len(got), len(want), err)
			}
		}
		conn.Close()
		<-served
		server.Close()
		for _, pair := range []struct {
			source      connect.Id
			destination connect.Id
			byteCounts  []int
		}{
			{source: clientId, destination: peerId, byteCounts: []int{len(sent[0]), len(sent[4])}},
			{source: clientId, destination: streamId, byteCounts: []int{len(sent[2])}},
			{source: clientId, destination: connect.ControlId, byteCounts: []int{len(sent[3])}},
			{source: connect.ControlId, destination: clientId, byteCounts: []int{len(control), len(streams)}},
			{source: peerId, destination: clientId},
		} {
			if sizes := capture.FrameSizes(pair.source, pair.destination); !slices.Equal(sizes, pair.byteCounts) {
				t.Errorf("%s: frames of %v bytes from %s to %s, want %v", carrier.name, sizes, pair.source, pair.destination, pair.byteCounts)
			}
		}
		unsealed, leaked := 0, 0
		for _, finding := range capture.Scan() {
			switch {
			case finding.NeedleKind == privacyNeedleUnsealed:
				unsealed += 1
			case finding.Needle == "note" && finding.Class == PrivacyClassFrame:
				leaked += 1
			default:
				t.Errorf("%s: %s", carrier.name, finding)
			}
		}
		// the client's plaintext to its peer and the platform's plain words, which are no message of its transport; the
		// canary in the frame and in its message
		if unsealed != 2 || leaked == 0 {
			t.Errorf("%s: %d frames not sealed, and the canary found %d times", carrier.name, unsealed, leaked)
		}
	}
}

// A client that signs in with its first message is known by it from then on, and the message is the handler's.
func TestPrivacyExchangeLearnsAClientFromItsFirstMessage(t *testing.T) {
	clientId, peerId := connect.NewId(), connect.NewId()
	capture := NewPrivacyCapture()
	token := testClientToken(clientId)
	capture.AddSecret("by_client_jwt", []byte(token))
	auth, err := connect.EncodeFrame(&protocol.Auth{ByJwt: token, InstanceId: connect.NewId().Bytes()}, connect.DefaultProtocolVersion)
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan struct{})
	signedIn := []connect.Id{}
	server := httptest.NewServer(capture.WrapExchange("exchange", testUpgradeHandler(t, func(conn connect.H1MessageConn) {
		defer close(read)
		for range 2 {
			if _, _, err := conn.ReadMessage(); err != nil {
				t.Errorf("read a message: %v", err)
			}
		}
	}), func(byJwt *connect.ByJwt) { signedIn = append(signedIn, byJwt.ClientId) }))
	defer server.Close()
	conn := dialTestUpgrade(t, server.URL, false, false, http.Header{})
	defer conn.Close()
	for _, message := range [][]byte{auth, testTransferFrame(t, &protocol.TransferPath{DestinationId: peerId.Bytes()}, []byte("sealed"))} {
		if err := conn.WriteMessage(websocket.BinaryMessage, message); err != nil {
			t.Fatal(err)
		}
	}
	<-read
	if sizes := capture.FrameSizes(clientId, peerId); len(sizes) != 1 {
		t.Errorf("the client's frames: %v", sizes)
	}
	if !slices.Equal(signedIn, []connect.Id{clientId}) {
		t.Errorf("signed in by message: %v, want %s once", signedIn, clientId)
	}
	findings := capture.Scan()
	if len(findings) == 0 {
		t.Error("the token in the first message was not seen")
	}
	if err := capture.ExpectCredential("by_client_jwt", PrivacyClassHandler, "exchange request message"); err != nil {
		t.Fatal(err)
	}
	if findings := capture.Scan(); len(findings) != 0 {
		t.Errorf("a token where a client signs in: %v", findings)
	}
}

// Another server's WebSocket is read message by message, a masked one, a fragmented one and a close's reason, and the
// request's own head stands beside them while the connection is still open.
func TestPrivacyHandlerReadsAWebSocketsMessages(t *testing.T) {
	capture := NewPrivacyCapture()
	kinds := []string{"head", "whole", "fragmented", "answer", "reason"}
	canaries := map[string]string{}
	for _, kind := range kinds {
		canaries[kind] = capture.CanaryText(kind)
	}
	served := make(chan struct{})
	server := httptest.NewServer(capture.WrapHandler("tunnel", testUpgradeHandler(t, func(conn connect.H1MessageConn) {
		defer close(served)
		for range 2 {
			if _, _, err := conn.ReadMessage(); err != nil {
				t.Errorf("read a message: %v", err)
			}
		}
		if err := conn.WriteMessage(websocket.TextMessage, []byte(canaries["answer"])); err != nil {
			t.Errorf("answer: %v", err)
		}
		var closed *websocket.CloseError
		if _, _, err := conn.ReadMessage(); !errors.As(err, &closed) {
			t.Errorf("the client's close: %v", err)
		}
	})))
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(server.URL, "http"), http.Header{"X-Note": []string{canaries["head"]}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.WriteMessage(websocket.TextMessage, []byte(canaries["whole"])); err != nil {
		t.Fatal(err)
	}
	// a writer flushes a fragment each time its buffer fills, here inside the canary
	writer, err := conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{strings.Repeat("x", 4096-20), canaries["fragmented"], strings.Repeat("y", 4096)} {
		if _, err := io.WriteString(writer, part); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if _, answer, err := conn.ReadMessage(); err != nil || string(answer) != canaries["answer"] {
		t.Fatalf("the answer: %q %v", answer, err)
	}
	open := map[string]bool{}
	for _, finding := range capture.Scan() {
		open[finding.Needle+" in "+finding.Source] = true
	}
	for _, want := range []string{"head in tunnel request head", "whole in tunnel request message", "fragmented in tunnel request message", "answer in tunnel response message"} {
		if !open[want] {
			t.Errorf("while the connection is open the scan has no %q: %v", want, open)
		}
	}
	if err := conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, canaries["reason"]), time.Now().Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	<-served
	for _, finding := range capture.Scan() {
		open[finding.Needle] = true
	}
	if !open["reason"] {
		t.Error("the close's reason was not looked at")
	}
}

// What the capture cannot read is a finding, never a pass: a protocol it does not know and a compressed WebSocket. A
// handler that refuses the upgrade is captured as any other answer.
func TestPrivacyUpgradeItCannotReadIsAFinding(t *testing.T) {
	const upgrade = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "
	for _, check := range []struct {
		name   string
		answer string
		want   string
	}{
		{name: "an unknown protocol", answer: upgrade + "weather/1\r\n\r\n", want: `became "weather/1"`},
		{name: "a compressed frame", answer: upgrade + "websocket\r\n\r\n\xc1\x01x", want: "uses an extension"},
		{name: "an answer that switches nothing", answer: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", want: "answered 200"},
		{name: "no answer of http's", answer: "weather\r\n\r\n", want: "does not read"},
	} {
		capture := NewPrivacyCapture()
		served := make(chan struct{}, 1)
		server := httptest.NewServer(capture.WrapHandler("engine", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() { served <- struct{}{} }()
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("%s: %v", check.name, err)
				return
			}
			defer conn.Close()
			io.WriteString(conn, check.answer)
		})))
		if response, err := http.Get(server.URL); err == nil {
			response.Body.Close()
		}
		<-served
		server.Close()
		if findings := capture.Scan(); len(findings) != 1 || !strings.Contains(findings[0].String(), check.want) {
			t.Errorf("%s: %v, want one that says %q", check.name, findings, check.want)
		}
	}
	capture := NewPrivacyCapture()
	server := httptest.NewServer(capture.WrapExchange("exchange", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}), nil))
	defer server.Close()
	response, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if count := capture.ItemCount(PrivacyClassHandler); count != 4 || len(capture.Scan()) != 0 {
		t.Errorf("a refusal: %d items, %v", count, capture.Scan())
	}
}

// Frames past what the capture holds are scanned as they pass and let go, and count as before.
func TestPrivacyFramesPastTheBoundAreScannedAndLetGo(t *testing.T) {
	settings := DefaultPrivacyCaptureSettings()
	settings.FrameHeldByteCount = 4096
	capture := NewPrivacyCaptureWithSettings(settings)
	canary := capture.CanaryText("note")
	source, destination := connect.NewId(), connect.NewId()
	sealed := testTransferFrame(t, &protocol.TransferPath{DestinationId: destination.Bytes()}, bytes.Repeat([]byte("s"), 1000))
	leaking := testTransferFrame(t, &protocol.TransferPath{DestinationId: destination.Bytes()}, []byte(canary))
	capture.AddFrame(source, destination, leaking)
	for range 40 {
		capture.AddFrame(source, destination, sealed)
	}
	if held := capture.frameByteCount; settings.FrameHeldByteCount < held {
		t.Errorf("%d bytes held, past %d", held, settings.FrameHeldByteCount)
	}
	report := capture.ScanReport()
	if count := report.ClassItemCounts[PrivacyClassFrame]; count != 41 || capture.ItemCount(PrivacyClassFrame) != 41 {
		t.Errorf("%d frames counted, want 41", count)
	}
	if len(report.Findings) != 1 || report.Findings[0].Needle != "note" || report.Findings[0].Class != PrivacyClassFrame {
		t.Errorf("the frame let go: %v", report.Findings)
	}
	// once more says the same
	if again := capture.Scan(); len(again) != 1 {
		t.Errorf("a second scan: %v", again)
	}
}
