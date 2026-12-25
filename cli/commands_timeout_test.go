//go:build unix

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A save the daemon holds for a base another device is to sign first, or a call it asks a person about, may wait longer
// than any request to the daemon may take: ur's own timeout stands still while the daemon says so, and the answer
// reaches the person.
func TestUrCallOutlastsItsTimeoutWhileTheDaemonsRequestWaits(t *testing.T) {
	const callTimeout = 2 * time.Second
	socketPath := filepath.Join(shortTestDirectory(t), "s")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() {
		served <- func() error {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			reader := bufio.NewReader(conn)
			if _, err := reader.ReadBytes('\n'); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(conn, "{\"ur_local\":1,\"version\":%q}\n", sidecar.Version); err != nil {
				return err
			}
			line, err := reader.ReadBytes('\n')
			if err != nil {
				return err
			}
			request := struct {
				Id json.RawMessage `json:"id"`
			}{}
			if err := json.Unmarshal(line, &request); err != nil {
				return err
			}
			waits := func(waiting bool) error {
				_, err := fmt.Fprintf(conn, "{\"jsonrpc\":\"2.0\",\"method\":%q,\"params\":{\"waiting\":%t}}\n", sidecar.DaemonNotifyRequestWaits, waiting)
				return err
			}
			if err := waits(true); err != nil {
				return err
			}
			<-time.After(callTimeout + callTimeout/2)
			if err := waits(false); err != nil {
				return err
			}
			_, err = fmt.Fprintf(conn, "{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":\"saved\"}\n", request.Id)
			return err
		}()
	}()
	defer func() {
		listener.Close()
		<-served
	}()
	cli, _, _ := newTestUrCli(socketPath)
	cli.settings.CallTimeout = callTimeout
	answer := ""
	if err := cli.callDaemon(t.Context(), "synthetic.save", nil, true, &answer); err != nil || answer != "saved" {
		t.Fatalf("a call whose request waited past its timeout: %q, %v", answer, err)
	}
}
