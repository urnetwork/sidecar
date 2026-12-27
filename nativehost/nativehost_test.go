// The frames, who may start the host, and the manifests, which name URnetwork's extension and no other.
package nativehost

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestFramesKeepTheirBounds(t *testing.T) {
	stream := &bytes.Buffer{}
	if err := WriteFrame(stream, []byte(`{"id":1}`)); err != nil {
		t.Fatal(err)
	}
	whole := stream.Bytes()
	if message, err := ReadFrame(bytes.NewReader(whole), 8); err != nil || string(message) != `{"id":1}` {
		t.Fatalf("%q %v", message, err)
	}
	if _, err := ReadFrame(bytes.NewReader(whole), 7); !errors.Is(err, ErrFrameLength) {
		t.Fatalf("a frame past the bound: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader(whole[:7]), 8); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a stream that ends inside a frame: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader(nil), 8); err != io.EOF {
		t.Fatalf("a stream that ends between frames: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader(binary.NativeEndian.AppendUint32(nil, 0)), 8); !errors.Is(err, ErrFrameLength) {
		t.Fatalf("an empty frame: %v", err)
	}
	for _, message := range [][]byte{nil, make([]byte, MaxFrameByteCount+1)} {
		if err := WriteFrame(io.Discard, message); !errors.Is(err, ErrFrameLength) {
			t.Fatalf("wrote a frame of %d bytes", len(message))
		}
	}
}

func TestALongReplyGoesInChunks(t *testing.T) {
	stream, reply := &bytes.Buffer{}, []byte(strings.Repeat("0123456789", 5))
	if err := WriteReply(stream, json.RawMessage("7"), reply, 20); err != nil {
		t.Fatal(err)
	}
	joined := []byte{}
	for index := range 3 {
		frame, err := ReadFrame(stream, MaxFrameByteCount)
		if err != nil {
			t.Fatal(err)
		}
		chunk := &Chunk{}
		if err := json.Unmarshal(frame, chunk); err != nil || chunk.Chunk.Index != index || chunk.Chunk.Count != 3 || string(chunk.Chunk.Id) != "7" {
			t.Fatalf("%s %v", frame, err)
		}
		data, err := base64.StdEncoding.DecodeString(chunk.DataBase64)
		if err != nil {
			t.Fatal(err)
		}
		joined = append(joined, data...)
	}
	if !bytes.Equal(joined, reply) || stream.Len() != 0 {
		t.Fatalf("%q", joined)
	}
}

func TestOnlyOurExtensionIsACaller(t *testing.T) {
	ids, err := PublishedIds()
	if err != nil || len(ids.Chrome) != 2 || len(ids.Firefox) != 1 {
		t.Fatalf("%+v %v", ids, err)
	}
	chrome, firefox := "chrome-extension://"+ids.Chrome[1]+"/", "/home/p/.mozilla/native-messaging-hosts/"+HostName+".json"
	for _, one := range []struct {
		arguments []string
		caller    string
		started   bool
	}{
		{[]string{chrome}, ids.Chrome[1], true},
		{[]string{chrome, "--parent-window=0"}, ids.Chrome[1], true},
		{[]string{firefox, ids.Firefox[0]}, ids.Firefox[0], true},
		{[]string{"chrome-extension://" + strings.Repeat("a", 32) + "/"}, "", true},
		{[]string{firefox, "someone@else.example"}, "", true},
		{[]string{ids.Firefox[0]}, "", false},
		{[]string{"urnetwork://add"}, "", false},
		{[]string{"--autostart"}, "", false},
		{nil, "", false},
	} {
		if caller, started := ids.Caller(one.arguments), StartedByBrowser(one.arguments); caller != one.caller || started != one.started {
			t.Errorf("%v: %q %v", one.arguments, caller, started)
		}
	}
}

func TestManifestsNameOurExtensionAlone(t *testing.T) {
	ids, err := PublishedIds()
	if err != nil {
		t.Fatal(err)
	}
	for _, browser := range MacBrowsers() {
		data, err := Manifest(ids, "/Applications/URnetwork.app/Contents/MacOS/URnetwork", browser.Firefox)
		if err != nil {
			t.Fatal(err)
		}
		manifest := &ManifestFile{}
		if err := json.Unmarshal(data, manifest); err != nil || manifest.Name != HostName || manifest.Type != "stdio" {
			t.Fatalf("%s %v", data, err)
		}
		if browser.Firefox != (len(manifest.AllowedExtensions) == 1) || browser.Firefox != (len(manifest.AllowedOrigins) == 0) {
			t.Errorf("%s: %s", browser.Name, data)
		}
		if strings.Contains(string(data), "*") {
			t.Errorf("%s names every extension", browser.Name)
		}
	}
	for _, bad := range []string{`{"chrome":["*"]}`, `{"firefox":["*"]}`, `{"chrome":["kpnk"]}`, `{"others":[]}`, `{} {}`, `[]`} {
		if ids, err := ParseIds([]byte(bad)); err == nil {
			t.Errorf("%s gave %+v", bad, ids)
		}
	}
}
