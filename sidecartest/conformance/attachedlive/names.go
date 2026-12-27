//go:build linux

// The name servers of the internet inside the closed container. ur asks them itself, past the computer's own resolver, so they stand on
// the container's loopback and say what /etc/hosts says, and of any other name that there is none.

package main

import (
	"net"
	"os"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

func serveNames(addresses []string) error {
	content, err := os.ReadFile("/etc/hosts")
	if err != nil {
		return err
	}
	hosts := map[string][4]byte{}
	for line := range strings.Lines(string(content)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if ip := net.ParseIP(fields[0]).To4(); ip != nil {
			for _, name := range fields[1:] {
				hosts[strings.ToLower(name)+"."] = [4]byte(ip)
			}
		}
	}
	failed := make(chan error)
	for _, address := range addresses {
		connection, err := net.ListenPacket("udp", net.JoinHostPort(address, "53"))
		if err != nil {
			return err
		}
		go func() {
			for buffer := make([]byte, 4096); ; {
				n, peer, err := connection.ReadFrom(buffer)
				if err != nil {
					failed <- err
					return
				}
				if said := answerName(buffer[:n], hosts); said != nil {
					connection.WriteTo(said, peer)
				}
			}
		}()
	}
	return <-failed
}

func answerName(asked []byte, hosts map[string][4]byte) []byte {
	parser := dnsmessage.Parser{}
	header, err := parser.Start(asked)
	if err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	answer := dnsmessage.Message{Header: dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true, RecursionDesired: header.RecursionDesired, RecursionAvailable: true},
		Questions: []dnsmessage.Question{question}}
	ip, found := hosts[strings.ToLower(question.Name.String())]
	if !found {
		answer.RCode = dnsmessage.RCodeNameError
	} else if question.Type == dnsmessage.TypeA {
		answer.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: ip}}}
	}
	said, err := answer.Pack()
	if err != nil {
		return nil
	}
	return said
}
