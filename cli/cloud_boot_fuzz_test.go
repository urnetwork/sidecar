// The first boot reader (§22.6) takes only synthetic metadata through the
// bounded transport. No seed can start enrollment or reach a real endpoint.
package main

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

// Exercise both the response bound and the credential projection. A bad
// input must yield no partial credential and only a fixed public error.
func FuzzCloudBootInvite(f *testing.F) {
	key := cloudBootMetadataTestKey(7)
	settings := defaultCloudBootMetadataSettings()
	valid := map[string]bool{}
	for _, holder := range [][]byte{nil, bytes.Repeat([]byte{3}, 16)} {
		encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(cloudBootMetadataTestBundle(holder))
		if err != nil {
			f.Fatal(err)
		}
		text := key + "#" + base64.RawURLEncoding.EncodeToString(encoded)
		valid[text] = true
		f.Add(text)
		f.Add(text + "\n")
		f.Add(text + "!")
	}
	f.Add("")
	f.Add(key + "#")
	f.Add(strings.Repeat("x", settings.AuthKey.MaxByteCount+1))
	f.Fuzz(func(t *testing.T, text string) {
		cloudBootMetadataTestEnvironment(t)
		response, body := cloudBootMetadataTestResponse(http.StatusOK, http.Header{cloudBootGceFlavorHeader: {cloudBootGceFlavor}}, text)
		calls := 0
		transport := cloudBootMetadataTestTransport(func(request *http.Request) (*http.Response, error) {
			calls++
			if calls != 1 || request.Method != http.MethodGet || request.URL.String() != cloudBootGceInviteUrl {
				t.Fatal("unexpected metadata request")
			}
			return response, nil
		})
		invite, err := readCloudBootMetadataInvite(t.Context(), cloudBootGcp, settings, transport)
		if calls != 1 || !body.closed || body.readByteCount > settings.AuthKey.MaxByteCount+1 {
			t.Fatal("metadata response escaped its read or lifetime bound")
		}
		if err != nil {
			if invite != nil || valid[text] || (err != errCloudBootMetadataInvite && err != errCloudBootMetadataResponse) {
				t.Fatal("incorrect metadata refusal")
			}
			return
		}
		if invite == nil || invite.credential == nil {
			t.Fatal("boot result lacks a credential")
		}
		defer invite.credential.Erase()
		bearer, fragment, ok := strings.Cut(strings.TrimSpace(text), "#")
		if !ok || len(text) > settings.AuthKey.MaxByteCount {
			t.Fatal("accepted incomplete or oversized metadata")
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(fragment)
		if err != nil {
			t.Fatal("accepted an invalid bundle encoding")
		}
		defer clear(raw)
		bundle := cloudBootMetadataTestBundle(nil)
		if err := proto.Unmarshal(raw, bundle); err != nil || bundle.GetVersion() != cloudBootInviteBundleVersion || len(bundle.ProtoReflect().GetUnknown()) != 0 {
			t.Fatal("accepted invalid bundle fields")
		}
		cloudBootMetadataTestCheckInvite(t, invite, bearer, bundle)
	})
}
