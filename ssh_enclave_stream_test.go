//go:build !ios_extension && !sidecar_http && !js

// Exercise both origin versions and the real measured session and command
// clients over the in-process SSH pipe with synthetic enrollment.
package sidecar

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
)

// Authenticate with the right device, evidence and signed origin.
// Neither a former request name nor an unknown one may admit an old reader.
func TestSshEnclaveStreamOldOrigin(t *testing.T) {
	shaped := enclaveStreamOrigin(true)
	unknown := strings.Replace(shaped, "-v1@", "-v2@", 1)
	if unknown == shaped {
		t.Fatal("expected a version one request name")
	}
	for _, name := range []string{enclaveStreamOrigin(false), unknown} {
		caller, world, host := testSshIncarnation(t)
		ctx, conn, done := caller.connect(t)
		local := caller.local
		config := &ssh.ClientConfig{
			User: "agent", Auth: []ssh.AuthMethod{ssh.PublicKeys(local.signer)},
			HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				if !host.matchesKey(local.registry, host.device, key) {
					return ErrSshDeviceKeyRefused
				}
				return nil
			},
		}
		client, channels, requests, err := ssh.NewClientConn(conn, "device:"+host.device.String(), config)
		if err != nil {
			t.Fatal(err)
		}
		go ssh.DiscardRequests(requests)
		go func() {
			for request := range channels {
				request.Reject(ssh.Prohibited, "no reverse channels")
			}
		}()
		if err := host.challenge(ctx, client, conn, world.verifier, local.settings); err != nil {
			t.Fatal(err)
		}
		channel, reply, err := client.OpenChannel("session", nil)
		if err != nil {
			t.Fatal(err)
		}
		go ssh.DiscardRequests(reply)
		statement, err := NewHarnessAttachOrigin(&HarnessAttachOriginArgs{
			NetworkId: local.network, SidecarId: local.device, EnclaveId: host.id, Incarnation: host.incarnation,
			ExchangeHash: client.SessionID(), Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin(),
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := caller.sign(statement)
		if err != nil {
			t.Fatal(err)
		}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := channel.SendRequest(name, true, body)
		client.Close()
		if err != nil || accepted || !errors.Is(<-done, ErrHarnessAttachOriginRefused) || len(caller.receipts) != 0 {
			t.Fatal("unrecognized origin reached the guest", name, err)
		}
	}
}

// Two real requests and responses count only the RPC payload, even on
// a link that closes immediately after receiving its second response.
func TestSshEnclaveStreamSession(t *testing.T) {
	caller, world, host := testSshIncarnation(t)
	ctx, conn, done := caller.connect(t)
	args, err := caller.local.openAttachChannel(ctx, conn, host.device, Id{}, caller.sign, HarnessPersonOrigin(), false, host, world.verifier)
	if err != nil {
		t.Fatal(err)
	}
	link, ok := args.Link.(*sshDeviceLink)
	if !ok || link.receive == nil || !args.enclaveEntry {
		t.Fatal("missing measured record reader")
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rows, err := session.listAgents(ctx)
		if err != nil || len(rows) != 1 || rows[0].Id != caller.agent.id {
			t.Fatal("lost measured listing", err)
		}
	}
	session.Close()
	if err := <-done; err != nil || len(caller.receipts) != 2 {
		t.Fatal("missing receipt pair", err)
	}
	receipt := caller.receipts[1]
	if receipt.GetServerByteCount() == 0 || receipt.GetClientByteCount() == 0 ||
		receipt.GetServerByteCount() != link.read.Load() || receipt.GetClientByteCount() != link.written.Load() {
		t.Fatal("measured receipt counted framing or lost data")
	}
}

// Separate stdout and stderr across fragmented records, preserve full
// logical counts, and reject either padding or the frame as progress.
func TestSshEnclaveStreamCommand(t *testing.T) {
	for _, body := range [][]byte{[]byte("yes"), bytes.Repeat([]byte("✓"), enclaveRecordSize)} {
		world := newTestSshCommand(t)
		client := world.client("exec")
		var stdout, stderr bytes.Buffer
		callbacks := 0
		client.onOutput = func(second bool, data []byte) error {
			callbacks++
			stream := &stdout
			if second {
				stream = &stderr
			}
			_, err := stream.Write(data)
			return err
		}
		world.backend.check = func(op *sshOperation, streams *sshCommandStreams) error {
			if _, err := streams.output.Write(body); err != nil {
				return err
			}
			_, err := streams.stderr.Write([]byte("note"))
			return err
		}
		if err := world.invoke(t, client, nil); err != nil {
			t.Fatal(err)
		}
		records := 1 + (len(body)-1)/(enclaveRecordSize-enclaveRecordHeader)
		if callbacks != records+1 || !bytes.Equal(stdout.Bytes(), body) || stderr.String() != "note" || client.exit != 7 || world.backend.calls != 1 {
			t.Fatal("changed command output, padding delivered or exit lost")
		}
		if len(world.caller.receipts) != 2 || world.caller.receipts[1].GetServerByteCount() != uint64(len(body)+4) {
			t.Fatal("missing or padded command receipt")
		}
	}
}
