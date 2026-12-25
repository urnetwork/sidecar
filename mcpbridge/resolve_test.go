package mcpbridge

// The enclave's address and ECH config list from its name's HTTPS record (DESIGN-MCP.md §51.10, §51.22): the record's
// ech= is the list; with no record, or none with ech, there is no list; a name that is no network's is refused.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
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
