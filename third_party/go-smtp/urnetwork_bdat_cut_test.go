package smtp_test

import (
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"testing"

	"github.com/emersion/go-smtp"
)

// A backend whose Data tells what it read of its message, and how that ended.
type bdatCutBackend struct {
	reads chan serveConnTestRead
}

func (be *bdatCutBackend) NewSession(_ *smtp.Conn) (smtp.Session, error) {
	return &bdatCutSession{backend: be}, nil
}

type bdatCutSession struct {
	serveConnSession
	backend *bdatCutBackend
}

func (s *bdatCutSession) Mail(from string, opts *smtp.MailOptions) error {
	return nil
}

func (s *bdatCutSession) Data(r io.Reader) error {
	data, err := io.ReadAll(r)
	s.backend.reads <- serveConnTestRead{data, err}
	return err
}

// URNETWORK.md's fourth change: a connection that ends inside a chunk ends
// the transfer as a reset does, so a Data never takes a message cut short for
// a whole one. The client closes as a sender that stops does, with TLS's
// close_notify, which the server reads as a plain end.
func TestUrnetworkBdatCutInsideAChunkIsNoWholeMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		// chunks sent whole before the cut one
		whole []string
		// the cut chunk's command, and what of it was sent
		command string
		sent    string
	}{
		{name: "the last chunk before its first byte", command: "BDAT 8 LAST"},
		{name: "the last chunk halfway", command: "BDAT 8 LAST", sent: "abcd"},
		{name: "the last chunk after a whole one", whole: []string{"abcd"}, command: "BDAT 8 LAST", sent: "ef"},
		{name: "a chunk with more to come", command: "BDAT 8", sent: "abcd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be := &bdatCutBackend{reads: make(chan serveConnTestRead, 1)}
			serverConn, clientConn, _ := serveConnTestPipe(t)
			serveConnTestHandshake(t, serverConn, clientConn)
			server := serveConnTestServer(be)
			served := serveConnTestGo(func() error {
				return server.ServeTlsConn(serverConn)
			})
			text := textproto.NewConn(clientConn)
			serveConnTestEhlo(t, text)
			command := func(line string, data string) {
				t.Helper()
				if err := text.PrintfLine("%s", line); err != nil {
					t.Fatal(err)
				}
				if data != "" {
					if _, err := clientConn.Write([]byte(data)); err != nil {
						t.Fatal(err)
					}
				}
			}
			want := ""
			expect := func(line string, data string) {
				t.Helper()
				command(line, data)
				if _, _, err := text.ReadResponse(250); err != nil {
					t.Fatalf("%q: %v", line, err)
				}
				want += data
			}

			expect("MAIL FROM:<a@client.example>", "")
			expect("RCPT TO:<b@mx.example>", "")
			for _, chunk := range tc.whole {
				expect(fmt.Sprintf("BDAT %d", len(chunk)), chunk)
			}
			command(tc.command, tc.sent)
			want += tc.sent
			clientConn.Close()

			read := <-be.reads
			if read.err == nil {
				t.Errorf("a message cut after %d bytes was handed over as a whole one", len(read.data))
			} else if !errors.Is(read.err, smtp.ErrDataReset) {
				t.Errorf("the cut message's read ended with %v, not ErrDataReset", read.err)
			}
			if string(read.data) != want {
				t.Errorf("the cut message's read got %q, not %q", read.data, want)
			}
			if err := <-served; err != nil {
				t.Errorf("the session ended with %v", err)
			}
		})
	}
}
