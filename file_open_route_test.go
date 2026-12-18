//go:build !ios_extension && !sidecar_http

// A saved host is scoped to one explicit save on one device. A shared
// draft alone is never an instruction to reach a network endpoint.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
)

// Restoring the original request is permitted only with its whole
// authenticated envelope and matching target and checkpoint.
func TestFileEditorSaveRouteRestart(t *testing.T) {
	device, vault, id := newFileIdentity(), newFileIdentity(), newFileIdentity()
	const name = "notes.md"
	data := []byte(`{"waiting":true,"path":"notes.md","edited":"YWJj"}`)
	for _, route := range []fileSaveRoute{{}, {Host: "enclave:studio"}, {AgentId: newFileIdentity().String()}} {
		receipt := &fileSaveReceipt{Device: device, Vault: vault, Draft: id, Hash: sha256.Sum256(data), Route: route}
		wire, err := json.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := readFileSaveReceipt(bytes.NewReader(wire), device, vault, id, name, data)
		if err != nil || actual != route {
			t.Fatalf("restart %+v %v", actual, err)
		}
		reject := func(wire []byte, device, vault, id Id, path string, data []byte) {
			t.Helper()
			actual, err := readFileSaveReceipt(bytes.NewReader(wire), device, vault, id, path, data)
			if !errors.Is(err, ErrFileDraftChanged) || actual != (fileSaveRoute{}) {
				t.Fatalf("restored invalid request %+v %v", actual, err)
			}
		}
		reject(wire, newFileIdentity(), vault, id, name, data)
		reject(wire, device, newFileIdentity(), id, name, data)
		reject(wire, device, vault, newFileIdentity(), name, data)
		reject(wire, device, vault, id, "other.md", data)
		reject(wire, device, vault, id, name, bytes.ReplaceAll(data, []byte("YWJj"), []byte("ZGVm")))
		reject(wire[:len(wire)-1], device, vault, id, name, data)
		reject(append(bytes.Clone(wire), '0'), device, vault, id, name, data)
		ordinary := bytes.ReplaceAll(data, []byte("true"), []byte("false"))
		receipt.Hash = sha256.Sum256(ordinary)
		wire, err = json.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		reject(wire, device, vault, id, name, ordinary)
	}
}
