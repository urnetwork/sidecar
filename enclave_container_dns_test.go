//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// A question for name's address in wire form.
func testEnclaveDnsQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// query's answer, one TXT record of byteCount bytes in strings of at most 200.
func testEnclaveDnsReply(t *testing.T, query []byte, byteCount int) []byte {
	t.Helper()
	message := &dnsmessage.Message{}
	if err := message.Unpack(query); err != nil {
		t.Fatal(err)
	}
	message.Response = true
	texts := []string{}
	for 0 < byteCount {
		count := min(byteCount, 200)
		texts = append(texts, string(bytes.Repeat([]byte{'a'}, count)))
		byteCount -= count
	}
	message.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.TXTResource{TXT: texts},
	}}
	reply, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

// The container's nameserver: an answer as it came, a long one whole over TCP after a cut one over UDP, a server failure
// where there is no answer or another question's, nothing for what is no question, and an end that waits for all of it.
func TestEnclaveContainerDns(t *testing.T) {
	answer := func(ctx context.Context, query []byte) ([]byte, error) {
		message := &dnsmessage.Message{}
		if err := message.Unpack(query); err != nil {
			return nil, err
		}
		switch message.Questions[0].Name.String() {
		case "short.example.":
			return testEnclaveDnsReply(t, query, 10), nil
		case "long.example.":
			return testEnclaveDnsReply(t, query, 3000), nil
		case "other.example.":
			return testEnclaveDnsReply(t, testEnclaveDnsQuery(t, message.ID+1, "short.example."), 10), nil
		}
		return nil, errors.New("no internet")
	}
	settings := DefaultEnclaveContainerDnsSettings()
	server := &enclaveContainerDns{settings: settings, answer: answer, queries: make(chan struct{}, settings.QueryCount), conns: make(chan struct{}, settings.ConnCount)}
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	context.AfterFunc(ctx, func() {
		packets.Close()
		listener.Close()
	})
	server.running.Go(func() { server.serveUdp(ctx, packets) })
	server.running.Go(func() { server.serveTcp(ctx, listener) })
	udp, err := net.Dial("udp4", packets.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	tcp, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	deadline := time.Now().Add(30 * time.Second)
	udp.SetDeadline(deadline)
	tcp.SetDeadline(deadline)
	overUdp := func(query []byte) *dnsmessage.Message {
		t.Helper()
		if _, err := udp.Write(query); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 65535)
		n, err := udp.Read(buffer)
		if err != nil {
			t.Fatal(err)
		}
		reply := &dnsmessage.Message{}
		if err := reply.Unpack(buffer[:n]); err != nil || reply.ID != binary.BigEndian.Uint16(query) || !reply.Response || len(reply.Questions) != 1 {
			t.Fatalf("%x: %v", buffer[:n], err)
		}
		return reply
	}
	// no question at all, and an answer sent to the server: the next reply is the next question's
	for _, junk := range [][]byte{{1}, testEnclaveDnsReply(t, testEnclaveDnsQuery(t, 9, "short.example."), 1)} {
		if _, err := udp.Write(junk); err != nil {
			t.Fatal(err)
		}
	}
	if reply := overUdp(testEnclaveDnsQuery(t, 1, "short.example.")); reply.RCode != dnsmessage.RCodeSuccess || reply.Truncated || len(reply.Answers) != 1 {
		t.Fatalf("a short answer: %+v", reply)
	}
	if reply := overUdp(testEnclaveDnsQuery(t, 2, "long.example.")); !reply.Truncated || len(reply.Answers) != 0 {
		t.Fatalf("a long answer over UDP: %+v", reply)
	}
	for id, name := range map[uint16]string{3: "gone.example.", 4: "other.example."} {
		if reply := overUdp(testEnclaveDnsQuery(t, id, name)); reply.RCode != dnsmessage.RCodeServerFailure || len(reply.Answers) != 0 {
			t.Fatalf("%s: %+v", name, reply)
		}
	}
	for id := uint16(5); id < 7; id += 1 {
		query := testEnclaveDnsQuery(t, id, "long.example.")
		if _, err := tcp.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(tcp, size[:]); err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(tcp, raw); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, testEnclaveDnsReply(t, query, 3000)) {
			t.Fatalf("%d bytes over TCP", len(raw))
		}
	}
	cancel()
	server.running.Wait()
}

// The daemon's public resolvers: closed until a mode with an internet, the question's own id on an answer that was asked
// for without one, the next resolver where one fails or is silent, and closed again.
func TestEnclaveDnsUpstream(t *testing.T) {
	var asked, refused atomic.Int32
	good := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		query, err := io.ReadAll(request.Body)
		if err != nil || binary.BigEndian.Uint16(query) != 0 || request.Header.Get("Content-Type") != "application/dns-message" {
			t.Errorf("asked %x with %v (%v)", query, request.Header, err)
		}
		asked.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(testEnclaveDnsReply(t, query, 10))
	}))
	defer good.Close()
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		refused.Add(1)
		http.Redirect(w, request, good.URL, http.StatusFound)
	}))
	defer bad.Close()
	release := make(chan struct{})
	silent := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		select {
		case <-release:
		case <-request.Context().Done():
		}
	}))
	defer silent.Close()
	defer close(release)
	newUpstream := func(urls ...string) *EnclaveDnsUpstream {
		settings := DefaultEnclaveDnsUpstreamSettings()
		settings.Urls, settings.UrlTimeout = urls, 200*time.Millisecond
		upstream := NewEnclaveDnsUpstream(settings)
		upstream.newTransport = func() *http.Transport {
			// the test's servers share one certificate
			return good.Client().Transport.(*http.Transport).Clone()
		}
		return upstream
	}
	query := testEnclaveDnsQuery(t, 0x1234, "short.example.")
	want := testEnclaveDnsReply(t, query, 10)

	upstream := newUpstream(bad.URL, silent.URL, good.URL)
	if _, err := upstream.Exchange(t.Context(), query); !errors.Is(err, ErrEnclaveDnsUpstream) || asked.Load()+refused.Load() != 0 {
		t.Fatalf("before a mode with an internet: %v", err)
	}
	upstream.SetOn(true)
	for range 2 {
		if answer, err := upstream.Exchange(t.Context(), query); err != nil || !bytes.Equal(answer, want) {
			t.Fatalf("%x, %v", answer, err)
		}
	}
	if asked.Load() != 2 || refused.Load() != 2 {
		t.Fatalf("%d answered, %d refused", asked.Load(), refused.Load())
	}
	upstream.SetOn(false)
	if _, err := upstream.Exchange(t.Context(), query); !errors.Is(err, ErrEnclaveDnsUpstream) || asked.Load() != 2 {
		t.Fatalf("after it closed: %v", err)
	}
	nobody := newUpstream(bad.URL)
	nobody.SetOn(true)
	if _, err := nobody.Exchange(t.Context(), query); !errors.Is(err, ErrEnclaveDnsUpstream) {
		t.Fatalf("with no resolver that answers: %v", err)
	}
	for _, address := range DefaultEnclaveDnsUpstreamSettings().Urls {
		request, err := http.NewRequest(http.MethodPost, address, nil)
		if err != nil || request.URL.Scheme != "https" || net.ParseIP(request.URL.Hostname()) == nil {
			t.Errorf("%s needs a name or no TLS (%v)", address, err)
		}
	}
}
