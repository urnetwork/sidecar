//go:build !ios_extension && !sidecar_http

// ATTEST-M14-05's binding schemes (DESIGN-COMPUTE §5.5) on testdata/attest/scheme/vectors.json, whose report data were
// computed when the vectors were written by an implementation apart from attest_scheme.go (Python's hashlib, from the
// design's text and this file's readings), so each function here is held to a second reading of the same bytes.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// The vectors' file.
const testAttestSchemeVectorsPath = "testdata/attest/scheme/vectors.json"

type testAttestSchemeVectors struct {
	Enclave []struct {
		Name            string            `json:"name"`
		Nonce           string            `json:"nonce"`
		BootstrapSha256 string            `json:"bootstrap_sha256"`
		Keys            map[string]string `json:"keys"`
		SetupSecret     string            `json:"setup_secret"`
		KeysSha256      string            `json:"keys_sha256"`
		ReportData      string            `json:"report_data"`
	} `json:"enclave"`
	EnclaveSession []struct {
		Name         string `json:"name"`
		Nonce        string `json:"nonce"`
		ExchangeHash string `json:"exchange_hash"`
		ReportData   string `json:"report_data"`
	} `json:"enclave_session"`
	EnclaveSshSetup []struct {
		Name                string   `json:"name"`
		InstalledKeys       []string `json:"installed_keys"`
		EnclaveId           string   `json:"enclave_id"`
		ExchangeHash        string   `json:"exchange_hash"`
		InstalledKeysSha256 string   `json:"installed_keys_sha256"`
		ReportData          string   `json:"report_data"`
	} `json:"enclave_ssh_setup"`
	ChutesE2e []struct {
		Name                  string `json:"name"`
		Nonce                 string `json:"nonce"`
		E2ePublicKey          string `json:"e2e_public_key"`
		CertificateSpkiSha256 string `json:"certificate_spki_sha256"`
		ReportData            string `json:"report_data"`
		GpuNonce              string `json:"gpu_nonce"`
	} `json:"chutes_e2e"`
}

func testAttestSchemeVectorsRead(t *testing.T) *testAttestSchemeVectors {
	t.Helper()
	data, err := os.ReadFile(testAttestSchemeVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	vectors := &testAttestSchemeVectors{}
	if err := json.Unmarshal(data, vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Enclave) == 0 || len(vectors.EnclaveSession) == 0 || len(vectors.EnclaveSshSetup) == 0 || len(vectors.ChutesE2e) == 0 {
		t.Fatal("a scheme without vectors")
	}
	return vectors
}

func testAttestHex(t *testing.T, text string) []byte {
	t.Helper()
	if text == "" {
		return nil
	}
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// ur-enclave-v1's H and report data, with and without the setup secret.
func TestAttestSchemeEnclaveVectors(t *testing.T) {
	for _, vector := range testAttestSchemeVectorsRead(t).Enclave {
		keys := &AttestEnclaveKeys{
			Provisioning: testAttestHex(t, vector.Keys["provisioning"]),
			SshHost:      testAttestHex(t, vector.Keys["ssh_host"]),
			Identity:     testAttestHex(t, vector.Keys["identity"]),
			Client:       testAttestHex(t, vector.Keys["client"]),
			Reader:       testAttestHex(t, vector.Keys["reader"]),
		}
		keysSha256, err := AttestEnclaveKeysSha256(keys)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(keysSha256[:]) != vector.KeysSha256 {
			t.Errorf("%s: H %x", vector.Name, keysSha256)
		}
		reportData, err := AttestReportDataEnclave(testAttestHex(t, vector.Nonce), testAttestHex(t, vector.BootstrapSha256), keysSha256[:], testAttestHex(t, vector.SetupSecret))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(reportData[:]) != vector.ReportData {
			t.Errorf("%s: report data %x", vector.Name, reportData)
		}
	}
}

// ur-enclave-session-v1's report data, for exchange hashes of both sizes.
func TestAttestSchemeEnclaveSessionVectors(t *testing.T) {
	for _, vector := range testAttestSchemeVectorsRead(t).EnclaveSession {
		reportData, err := AttestReportDataEnclaveSession(testAttestHex(t, vector.Nonce), testAttestHex(t, vector.ExchangeHash))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(reportData[:]) != vector.ReportData {
			t.Errorf("%s: report data %x", vector.Name, reportData)
		}
	}
}

// ur-enclave-ssh-setup-v1's installed keys' hash, whatever order the keys come in, and its report data.
func TestAttestSchemeEnclaveSshSetupVectors(t *testing.T) {
	for _, vector := range testAttestSchemeVectorsRead(t).EnclaveSshSetup {
		keys := [][]byte{}
		for _, key := range vector.InstalledKeys {
			keys = append(keys, testAttestHex(t, key))
		}
		// the keys' order in the call changes nothing: they are sorted first
		reversed := [][]byte{}
		for i := len(keys) - 1; 0 <= i; i -= 1 {
			reversed = append(reversed, keys[i])
		}
		for _, order := range [][][]byte{keys, reversed} {
			installedSha256, err := AttestSshInstalledKeysSha256(order)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(installedSha256[:]) != vector.InstalledKeysSha256 {
				t.Errorf("%s: installed keys' hash %x", vector.Name, installedSha256)
			}
		}
		reportData, err := AttestReportDataEnclaveSshSetup(testAttestHex(t, vector.InstalledKeysSha256), testAttestHex(t, vector.EnclaveId), testAttestHex(t, vector.ExchangeHash))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(reportData[:]) != vector.ReportData {
			t.Errorf("%s: report data %x", vector.Name, reportData)
		}
	}
}

// chutes-e2e-v1's report data and the nonce its GPUs answer.
func TestAttestSchemeChutesE2eVectors(t *testing.T) {
	for _, vector := range testAttestSchemeVectorsRead(t).ChutesE2e {
		nonce, key := testAttestHex(t, vector.Nonce), testAttestHex(t, vector.E2ePublicKey)
		reportData, err := AttestReportDataChutesE2e(nonce, key, testAttestHex(t, vector.CertificateSpkiSha256))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(reportData[:]) != vector.ReportData {
			t.Errorf("%s: report data %x", vector.Name, reportData)
		}
		gpuNonce := attestChutesGpuNonce(nonce, key)
		if hex.EncodeToString(gpuNonce[:]) != vector.GpuNonce || !bytes.Equal(gpuNonce[:], reportData[:32]) {
			t.Errorf("%s: GPU nonce %x", vector.Name, gpuNonce)
		}
	}
}

// Every scheme refuses an input missing or of the wrong size, and the installed keys a key listed twice: the caller's
// error, never a report data made of nothing.
func TestAttestSchemeInputsRefused(t *testing.T) {
	thirtyTwo := bytes.Repeat([]byte{0x01}, 32)
	keys := &AttestEnclaveKeys{Provisioning: thirtyTwo, SshHost: thirtyTwo, Identity: thirtyTwo, Client: thirtyTwo, Reader: thirtyTwo}
	refusals := []func() error{
		func() error { _, err := AttestEnclaveKeysSha256(nil); return err },
		func() error {
			_, err := AttestEnclaveKeysSha256(&AttestEnclaveKeys{Provisioning: thirtyTwo, SshHost: thirtyTwo, Identity: thirtyTwo, Client: thirtyTwo})
			return err
		},
		func() error { _, err := AttestReportDataEnclave(nil, thirtyTwo, thirtyTwo, nil); return err },
		func() error { _, err := AttestReportDataEnclave(thirtyTwo, thirtyTwo[:31], thirtyTwo, nil); return err },
		func() error { _, err := AttestReportDataEnclave(thirtyTwo, thirtyTwo, thirtyTwo[:31], nil); return err },
		func() error {
			_, err := AttestReportDataEnclave(thirtyTwo, thirtyTwo, thirtyTwo, thirtyTwo[:16])
			return err
		},
		func() error { _, err := AttestReportDataEnclaveSession(thirtyTwo, nil); return err },
		func() error { _, err := AttestReportDataEnclaveSession(nil, thirtyTwo); return err },
		func() error { _, err := AttestSshInstalledKeysSha256(nil); return err },
		func() error { _, err := AttestSshInstalledKeysSha256([][]byte{thirtyTwo, {}}); return err },
		func() error {
			_, err := AttestSshInstalledKeysSha256([][]byte{thirtyTwo, bytes.Clone(thirtyTwo)})
			return err
		},
		func() error {
			_, err := AttestReportDataEnclaveSshSetup(thirtyTwo[:31], thirtyTwo, thirtyTwo)
			return err
		},
		func() error { _, err := AttestReportDataEnclaveSshSetup(thirtyTwo, nil, thirtyTwo); return err },
		func() error { _, err := AttestReportDataChutesE2e(thirtyTwo, nil, thirtyTwo); return err },
		func() error { _, err := AttestReportDataChutesE2e(thirtyTwo, thirtyTwo, thirtyTwo[:31]); return err },
	}
	for i, refusal := range refusals {
		if err := refusal(); !errors.Is(err, ErrAttestSchemeInput) {
			t.Errorf("case %d: err %v, want ErrAttestSchemeInput", i, err)
		}
	}
	if _, err := AttestEnclaveKeysSha256(keys); err != nil {
		t.Fatal(err)
	}
}
