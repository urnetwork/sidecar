package mcpbridge

// The enclave's address and ECH config list from its name's HTTPS record (DESIGN-MCP.md §51.10, §51.22): the record's
// ech= is the list; with no record, or none with ech, there is no list; a name that is no network's is refused.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// An HTTPS RDATA: priority 1, target ".", alpn h2, and ech when given.
func testHttpsRdata(ech []byte) []byte {
	data := &bytes.Buffer{}
	binary.Write(data, binary.BigEndian, uint16(1))
	data.WriteByte(0)
	binary.Write(data, binary.BigEndian, uint16(1)) // alpn
	binary.Write(data, binary.BigEndian, uint16(3))
	data.WriteByte(2)
	data.WriteString("h2")
	if ech != nil {
		binary.Write(data, binary.BigEndian, svcParamKeyEch)
		binary.Write(data, binary.BigEndian, uint16(len(ech)))
		data.Write(ech)
	}
	return data.Bytes()
}

// A resolver that answers name's HTTPS query with rdata, or NXDOMAIN with nil, and fails the test on another question.
func testHttpsExchange(t *testing.T, name string, rdata []byte) DnsExchange {
	return func(ctx context.Context, query []byte) ([]byte, error) {
		var parser dnsmessage.Parser
		header, err := parser.Start(query)
		if err != nil {
			return nil, err
		}
		question, err := parser.Question()
		if err != nil || question.Name.String() != name || question.Type != dnsTypeHttps {
			t.Errorf("asked %v", question)
			return nil, errors.New("wrong question")
		}
		answerHeader := dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true}
		if rdata == nil {
			answerHeader.RCode = dnsmessage.RCodeNameError
		}
		builder := dnsmessage.NewBuilder(nil, answerHeader)
		builder.StartQuestions()
		builder.Question(question)
		builder.StartAnswers()
		if rdata != nil {
			builder.UnknownResource(dnsmessage.ResourceHeader{Name: question.Name, Type: dnsTypeHttps, Class: dnsmessage.ClassINET, TTL: 300},
				dnsmessage.UnknownResource{Type: dnsTypeHttps, Data: rdata})
		}
		return builder.Finish()
	}
}

func TestHttpsRecordResolverReadsTheEchConfigList(t *testing.T) {
	echConfigList := []byte{0, 4, 0xfe, 0x0d, 0, 0}
	resolver := &HttpsRecordResolver{Root: "ur.network", Exchange: testHttpsExchange(t, "mcp.testnet.ur.network.", testHttpsRdata(echConfigList))}
	endpoint, err := resolver.ResolveEnclave(context.Background(), "testnet")
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.Url != "https://mcp.testnet.ur.network/mcp" || !bytes.Equal(endpoint.EchConfigList, echConfigList) {
		t.Fatalf("resolved %+v", endpoint)
	}

	noEch := &HttpsRecordResolver{Root: "ur.network", Exchange: testHttpsExchange(t, "mcp.testnet.ur.network.", testHttpsRdata(nil))}
	if endpoint, err := noEch.ResolveEnclave(context.Background(), "testnet"); err != nil || len(endpoint.EchConfigList) != 0 {
		t.Fatalf("a record with no ech: %+v, %v", endpoint, err)
	}
	none := &HttpsRecordResolver{Root: "ur.network", Exchange: testHttpsExchange(t, "mcp.testnet.ur.network.", nil)}
	if endpoint, err := none.ResolveEnclave(context.Background(), "testnet"); err != nil || len(endpoint.EchConfigList) != 0 {
		t.Fatalf("no record: %+v, %v", endpoint, err)
	}
	for _, network := range []string{"", "Test", "a.b", "-x", "x_y"} {
		if _, err := resolver.ResolveEnclave(context.Background(), network); !errors.Is(err, ErrNetworkName) {
			t.Errorf("%q: %v", network, err)
		}
	}
}

// The answer to query that says it was cut short, with no record in it.
func testTruncatedAnswer(query []byte) ([]byte, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil, err
	}
	question, err := parser.Question()
	if err != nil {
		return nil, err
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Truncated: true, RecursionAvailable: true})
	builder.StartQuestions()
	builder.Question(question)
	return builder.Finish()
}

// An answer cut short is an error: read as no record, it would send the network's name in the clear.
func TestHttpsRecordResolverRefusesACutAnswer(t *testing.T) {
	resolver := &HttpsRecordResolver{Root: "ur.network", Exchange: func(ctx context.Context, query []byte) ([]byte, error) {
		return testTruncatedAnswer(query)
	}}
	if endpoint, err := resolver.ResolveEnclave(context.Background(), "testnet"); !errors.Is(err, ErrResolve) {
		t.Fatalf("a cut answer: %+v, %v", endpoint, err)
	}
}

// Listens on one loopback port over UDP and TCP.
func testNameserverListen(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	for range 16 {
		packets, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", packets.LocalAddr().String())
		if err != nil {
			// the port is another's over TCP
			packets.Close()
			continue
		}
		t.Cleanup(func() {
			packets.Close()
			listener.Close()
		})
		return packets, listener
	}
	t.Fatal("no port is free over UDP and TCP")
	return nil, nil
}

// A list with a post-quantum key does not fit a UDP answer: the nameserver cuts it there, and the exchange returns the
// whole of it over TCP. The query says how large a UDP answer it takes.
func TestNameserverDnsExchangeReadsACutAnswerOverTcp(t *testing.T) {
	packets, listener := testNameserverListen(t)
	const name = "mcp.testnet.ur.network."
	echConfigList := bytes.Repeat([]byte{0xe5}, 1300)
	whole := testHttpsExchange(t, name, testHttpsRdata(echConfigList))
	served := make(chan error, 2)
	go func() {
		query := make([]byte, 512)
		n, from, err := packets.ReadFrom(query)
		if err != nil {
			served <- err
			return
		}
		answer, err := testTruncatedAnswer(query[:n])
		if err == nil {
			_, err = packets.WriteTo(answer, from)
		}
		served <- err
	}()
	queries := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		length := make([]byte, 2)
		if _, err := io.ReadFull(conn, length); err != nil {
			served <- err
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(length))
		if _, err := io.ReadFull(conn, query); err != nil {
			served <- err
			return
		}
		queries <- query
		answer, err := whole(context.Background(), query)
		if err == nil {
			_, err = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
		}
		served <- err
	}()
	resolver := &HttpsRecordResolver{Root: "ur.network", Exchange: func(ctx context.Context, query []byte) ([]byte, error) {
		return nameserverDnsExchange(ctx, packets.LocalAddr().String(), query)
	}}
	endpoint, err := resolver.ResolveEnclave(context.Background(), "testnet")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(endpoint.EchConfigList, echConfigList) {
		t.Fatalf("a list of %d bytes, want %d", len(endpoint.EchConfigList), len(echConfigList))
	}
	for range 2 {
		if err := <-served; err != nil {
			t.Fatal(err)
		}
	}
	var parser dnsmessage.Parser
	if _, err := parser.Start(<-queries); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(parser.SkipAllQuestions(), parser.SkipAllAnswers(), parser.SkipAllAuthorities()); err != nil {
		t.Fatal(err)
	}
	if option, err := parser.AdditionalHeader(); err != nil || option.Type != dnsmessage.TypeOPT || option.Class != dnsMessageMaxLen {
		t.Fatalf("the query's option record %+v, %v", option, err)
	}
}
