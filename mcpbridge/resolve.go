package mcpbridge

// The enclave's address from DNS (DESIGN-MCP.md §51.10, §51.22; R-AG-19): every network's mcp.<net>.<root> has an
// HTTPS record from its creation, carrying the enclave key set's ECH config list (ech=) once G-ECH-enclave is open. The
// bridge reads that record (RFC 9460) and dials https://mcp.<net>.<root>/mcp with the list; with no record, or one with
// no ech, the endpoint has no list and the bridge says the network's name is visible on the path (or refuses with
// RequireEch). The lookup goes to the system's resolver, so on a path without encrypted DNS the name is visible there
// too, which §51.15 lists among the limits.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// RFC 9460's HTTPS type and its ech parameter's key.
const (
	dnsTypeHttps     dnsmessage.Type = 65
	svcParamKeyEch   uint16          = 5
	dnsMessageMaxLen                 = 1232
)

// Sends one DNS query and answers the response.
type DnsExchange func(ctx context.Context, query []byte) ([]byte, error)

// An EnclaveResolver over the name's HTTPS record.
type HttpsRecordResolver struct {
	// The user root, ur.network.
	Root string
	// Nil sends the query over UDP to the first nameserver of /etc/resolv.conf.
	Exchange DnsExchange
	// One lookup's bound; 0 for 10 seconds.
	Timeout time.Duration
}

var ErrNetworkName = errors.New("not a network's name")

func (self *HttpsRecordResolver) ResolveEnclave(ctx context.Context, network string) (*EnclaveEndpoint, error) {
	if !isDnsLabel(network) || self.Root == "" {
		return nil, ErrNetworkName
	}
	name := "mcp." + network + "." + strings.TrimSuffix(self.Root, ".")
	endpoint := &EnclaveEndpoint{Url: "https://" + name + "/mcp"}
	timeout := self.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	exchange := self.Exchange
	if exchange == nil {
		exchange = systemDnsExchange
	}
	echConfigList, err := lookupEchConfigList(ctx, exchange, name)
	if err != nil {
		return nil, err
	}
	endpoint.EchConfigList = echConfigList
	return endpoint, nil
}

// Whether label is one lowercase LDH label, as a network's name is.
func isDnsLabel(label string) bool {
	if label == "" || 63 < len(label) || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range label {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// The ech= of name's HTTPS record, or none when it has no record or no ech.
func lookupEchConfigList(ctx context.Context, exchange DnsExchange, name string) ([]byte, error) {
	queryName, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, ErrNetworkName
	}
	id := uint16(time.Now().UnixNano())
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(dnsmessage.Question{Name: queryName, Type: dnsTypeHttps, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	query, err := builder.Finish()
	if err != nil {
		return nil, err
	}
	answer, err := exchange(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrResolve, err)
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(answer)
	if err != nil || header.ID != id || !header.Response {
		return nil, ErrResolve
	}
	if header.RCode == dnsmessage.RCodeNameError {
		return nil, nil
	}
	if header.RCode != dnsmessage.RCodeSuccess {
		return nil, ErrResolve
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, ErrResolve
	}
	for {
		resource, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return nil, nil
		}
		if err != nil {
			return nil, ErrResolve
		}
		if resource.Type != dnsTypeHttps {
			if err := parser.SkipAnswer(); err != nil {
				return nil, ErrResolve
			}
			continue
		}
		unknown, err := parser.UnknownResource()
		if err != nil {
			return nil, ErrResolve
		}
		if echConfigList, ok := httpsRecordEch(unknown.Data); ok {
			return echConfigList, nil
		}
	}
}

// The ech parameter of one HTTPS RDATA (RFC 9460 §2.2): priority, an uncompressed target name, then key-ordered
// parameters.
func httpsRecordEch(data []byte) ([]byte, bool) {
	if len(data) < 3 {
		return nil, false
	}
	offset := 2
	for {
		if len(data) <= offset {
			return nil, false
		}
		labelLen := int(data[offset])
		offset++
		if labelLen == 0 {
			break
		}
		if 63 < labelLen {
			return nil, false
		}
		offset += labelLen
	}
	for offset+4 <= len(data) {
		key := binary.BigEndian.Uint16(data[offset:])
		valueLen := int(binary.BigEndian.Uint16(data[offset+2:]))
		offset += 4
		if len(data) < offset+valueLen {
			return nil, false
		}
		if key == svcParamKeyEch && 0 < valueLen {
			return append([]byte{}, data[offset:offset+valueLen]...), true
		}
		offset += valueLen
	}
	return nil, false
}

// One query over UDP to the first nameserver of /etc/resolv.conf.
func systemDnsExchange(ctx context.Context, query []byte) ([]byte, error) {
	nameserver, err := firstNameserver("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(nameserver, "53"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	answer := make([]byte, dnsMessageMaxLen)
	n, err := conn.Read(answer)
	if err != nil {
		return nil, err
	}
	return answer[:n], nil
}

// The first nameserver line of a resolv.conf.
func firstNameserver(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && fields[0] == "nameserver" {
			return fields[1], nil
		}
	}
	return "", errors.New("no nameserver")
}
