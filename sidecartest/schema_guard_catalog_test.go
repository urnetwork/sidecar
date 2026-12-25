// The live privacy rows behind published prices, enrollment relays, and external requests (§2.8).
package sidecartest

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Each claim and price term must keep an exact wire assignment and a live quotation in the catalog row.
func TestSchemaGuardPublishedCatalog(t *testing.T) {
	guard, err := LoadSchemaGuard()
	if err != nil {
		t.Fatal(err)
	}
	row := guard.list.Row("compute-7")
	if row == nil || !row.Live() || !strings.Contains(row.Store, "compute_catalog_version") ||
		row.Ttl != "7 years" || !strings.Contains(row.Sees, "naming no user, network or device") {
		t.Fatal("compute-7 lost its catalog store, retention or identity restriction")
	}
	for _, name := range []string{
		"InferCatalogModel.weights", "InferCatalogModel.tiers", "InferCatalogModel.holder",
		"InferCatalogModel.custodian", "InferCatalogModel.region",
		"InferCatalogTier.name", "InferCatalogTier.window_seconds",
		"InferCatalogTier.input_nano_usd_per_million", "InferCatalogTier.output_nano_usd_per_million",
		"InferCatalogTier.cached_input_nano_usd_per_million",
	} {
		field := guard.areaFields[name]
		if field == nil || field.Number == 0 || field.Type == "" || field.Pending != "" ||
			guard.fieldMap.Fields[name] != row.Id || field.Sees == "" || !strings.Contains(row.Sees, field.Sees) {
			t.Errorf("%s needs a numbered, typed quotation of compute-7", name)
		}
	}
}

// The broker relays the bootstrap in memory. The lifecycle record stores its hash.
// A registering device supplies a custom-domain certificate chain, covered by cert-1.
func TestSchemaGuardBootstrapAndChain(t *testing.T) {
	guard, err := LoadSchemaGuard()
	if err != nil {
		t.Fatal(err)
	}
	row := guard.list.Row("compute-5")
	if row == nil || !row.Live() || row.Store != "memory only, in transit" ||
		row.Ttl != "not stored; relayed within 10 minutes; tunnel counts in metrics only" {
		t.Fatal("compute-5 lost its in-memory relay or retention bound")
	}
	for _, name := range []string{"EnclaveCreateRequest.bootstrap", "EnclaveVmEvidencePoll.bootstrap"} {
		if guard.fieldMap.Fields[name] != row.Id {
			t.Errorf("%s must remain in transit", name)
		}
	}
	for _, name := range []string{"EnclaveCreateRequest", "EnclaveView", "EnclaveProvisionRequest"} {
		if guard.fieldMap.Fields[name+".bootstrap_sha256"] != "compute-4" {
			t.Errorf("%s must account for the bootstrap hash in compute-4", name)
		}
	}
	chain := testTlsApiFields[reflect.TypeFor[sidecar.TlsCertRegisterArgs]()]["chain"]
	if chain.row != "cert-1" || !strings.Contains(chain.sees, "custom-domain chains") {
		t.Error("registering a certificate must name the custom-domain chain in cert-1")
	}
}

// A prose value can back an external disclosure only when the live row says what the host sees.
func TestSchemaGuardExternalRequests(t *testing.T) {
	guard, err := LoadSchemaGuard()
	if err != nil {
		t.Fatal(err)
	}
	for _, exposure := range []struct {
		rowId    string
		value    string
		excluded string
	}{
		{rowId: "ext-16", value: "URnetwork's authoritative queries, from the site, for a custom domain's mail names", excluded: "never a credential of theirs"},
		{rowId: "ext-16", value: "the signed template URnetwork mail and its values", excluded: "never a credential of theirs"},
		{rowId: "ext-17", value: "the client's address and time, which say that the address runs `ur`", excluded: "no account, token, cookie or sidecar id"},
		{rowId: "ext-17", value: "the file's name, which names the release, the system and the architecture", excluded: "no account, token, cookie or sidecar id"},
	} {
		row := guard.list.Row(exposure.rowId)
		if row == nil || !row.Live() || row.Store != "external" || guard.fieldMap.Values[exposure.value] != row.Id ||
			!strings.Contains(row.Sees, exposure.value) || !strings.Contains(row.Sees, exposure.excluded) {
			t.Errorf("%s must describe %q and preserve %q", exposure.rowId, exposure.value, exposure.excluded)
		}
	}
}

// Only the invoice notice's two-part deduplication input is exempt from object-family coverage.
func TestSchemaGuardPaygoNotice(t *testing.T) {
	guard, err := LoadSchemaGuard()
	if err != nil {
		t.Fatal(err)
	}
	literals, err := guard.keyLiterals()
	if err != nil {
		t.Fatal(err)
	}
	const notice = "paygo/<>/<>"
	found := 0
	for _, literal := range literals {
		if literal.text == notice {
			found += 1
			if !strings.HasPrefix(filepath.ToSlash(literal.position), "controller/compute_paygo.go:") {
				t.Errorf("unexpected notice source %s", literal.position)
			}
		}
	}
	if found != 1 || guard.fieldMap.NotKeys[notice] == "" {
		t.Fatal("expected exactly one accounted paygo notice")
	}
	other, ok := schemaGuardClassifyLiteral("paygo/%s/%s/%s")
	if !ok {
		t.Fatal("an extra path component must still be checked")
	}
	wantGuardFindings(t, guard.keyLiteralFindings(append(literals, other)), `object family paygo/, from "paygo/<>/<>/<>"`)
}
