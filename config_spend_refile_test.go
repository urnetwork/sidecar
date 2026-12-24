package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A re-file retires the grant it names, so a later statement about either is open where the re-file is.
func TestAnOpenRefileLeavesItsPredecessorOpen(t *testing.T) {
	predecessorId := bytes.Repeat([]byte{0x42}, sha256.Size)
	_, activate := newAclGrantFileWorld(t).refileStatement(t, predecessorId, aclTestDecisionNotAfter)
	if grantIds := configStatementGrantIds(&configStatement{body: activate}); len(grantIds) != 2 || !bytes.Equal(grantIds[0], activate.GetGrantId()) || !bytes.Equal(grantIds[1], predecessorId) {
		t.Fatalf("a re-file is about %x", grantIds)
	}

	net, grantAt := newTestSpentGrantNet(t)
	settings := testConfigLogSettings()
	settings.AclSpendCheck = nil
	log, err := net.replay(settings, grantAt)
	if err != nil {
		t.Fatal(err)
	}
	// the open entry is the re-file, as this reader would keep it
	activate.Header = net.header()
	log.keptEntry(grantAt).entry = &bridge.AuthEntry{N: grantAt, Kind: bridge.AuthEntryKindStatement, Body: net.sign(net.laptop, bridge.SignedType_SIGNED_GRANT_ACTIVATE, activate)}
	for _, one := range []struct {
		name    string
		grantId []byte
		open    bool
	}{
		{name: "the re-file's own", grantId: activate.GetGrantId(), open: true},
		{name: "the one it retires", grantId: predecessorId, open: true},
		{name: "another", grantId: bytes.Repeat([]byte{0x43}, sha256.Size)},
	} {
		if open := log.restsOnUnjudged(log.State(), &configStatement{body: &bridge.GrantRevoke{GrantId: one.grantId}}); open != one.open {
			t.Errorf("the end of %s grant is open %t, want %t", one.name, open, one.open)
		}
	}
}
