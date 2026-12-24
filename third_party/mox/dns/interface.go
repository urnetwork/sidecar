package dns

import (
	"context"
	"net"
)

// Resolver is the interface strict resolver implements.
type Resolver interface {
	LookupPort(ctx context.Context, network, service string) (port int, err error)
	LookupAddr(ctx context.Context, addr string) ([]string, Result, error) // Always returns absolute names, with trailing dot.
	LookupCNAME(ctx context.Context, host string) (string, Result, error)  // NOTE: returns an error if no CNAME record is present.
	LookupHost(ctx context.Context, host string) ([]string, Result, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, Result, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, Result, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, Result, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, Result, error)
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, Result, error)
	LookupTXT(ctx context.Context, name string) ([]string, Result, error)
	LookupTLSA(ctx context.Context, port int, protocol, host string) ([]TLSA, Result, error)
}
