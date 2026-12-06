package gkmservice

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestGkmEnclaveGroupFormsRefused(t *testing.T) {
	world := newGkmGroupWorld(t)
	fixture := world.fixture
	enclave := fixture.newSidecar("sc-enclave", &GkmSidecarFacts{Enclave: true})
	fixture.auth.grant(enclave.sidecarId, world.repoId, sidecar.AclEvsAdmin)
	enclaveToken := fixture.token(enclave.sidecarId, repoScope(world.repoId, "admin"))
	create := world.createRequest(world.groupId)
	ordinaryForm := create.Form
	create.Form = world.form(enclave, world.groupId, nil, 1)
	if reply := fixture.serve(http.MethodPost, "/gkm/groups", enclaveToken, fixture.marshal(create)); reply.Code != http.StatusForbidden {
		t.Fatalf("group creation by enclave admin: %d", reply.Code)
	}
	create.Form = ordinaryForm
	_, create.GenRotate = world.firstGeneration(enclave, world.groupId, fixture.clock.Now(), fakeGkmPin(10))
	if reply := world.postCreate(create); reply.Code != http.StatusForbidden {
		t.Fatalf("group creation with a first rotation signed by an enclave: %d", reply.Code)
	}
	if fixture.object("meta-2", GkmFormKey(world.repoId, 1)) != nil ||
		fixture.object("meta-2", GkmGenerationKey(world.groupId, 1)) != nil {
		t.Fatal("a refused group creation wrote a form or generation")
	}
	create.GenRotate = world.rotate1
	if reply := world.postCreate(create); reply.Code != http.StatusOK {
		t.Fatalf("group creation by ordinary admin: %d", reply.Code)
	}
	fixture.setRepoState(world.repoId, "meta-2", protocol.EvsRepoState_EVS_REPO_ACTIVE)

	nextGroupId := testId("group-reformed")
	reform := func(signer *gkmTestSidecar, token string) int {
		request := &protocol.GkmGroupReformRequest{Form: world.form(signer, nextGroupId, &world.groupId, 1)}
		path := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/forms"
		return fixture.serve(http.MethodPost, path, token, fixture.marshal(request)).Code
	}
	if status := reform(enclave, enclaveToken); status != http.StatusForbidden {
		t.Fatalf("group re-form by enclave admin: %d", status)
	}
	if fixture.object("meta-2", GkmFormKey(world.repoId, 2)) != nil {
		t.Fatal("a refused re-form wrote a form")
	}
	if status := reform(world.admin, world.adminToken); status != http.StatusOK {
		t.Fatalf("group re-form by ordinary admin: %d", status)
	}
}

func TestGkmEnclaveRotateAndWrapSignaturesRefused(t *testing.T) {
	world := newGkmCommitWorld(t)
	fixture := world.fixture
	enclave := fixture.newSidecar("sc-enclave", &GkmSidecarFacts{Enclave: true})
	now := fixture.clock.Now()
	readerKey, privateKey, err := sidecar.NewGkmReaderKey(
		enclave.sidecarId, now, now.Add(sidecar.GkmReaderKeyLifetime), enclave.sign)
	if err != nil {
		t.Fatal(err)
	}
	readerKeyBytes := fixture.marshal(readerKey)
	readToken := fixture.token(enclave.sidecarId, repoScope(world.repoId, "r"))
	if reply := fixture.serve(http.MethodPost, "/gkm/reader-key", readToken, readerKeyBytes); reply.Code != http.StatusOK {
		t.Fatalf("enclave registration of its own ReaderKey: %d", reply.Code)
	}
	if held := fixture.object("meta-1", GkmReaderKeyKey(enclave.sidecarId)); !bytes.Equal(held, readerKeyBytes) {
		t.Fatal("stored ReaderKey differs from the enclave's signed key")
	}
	publicKey := privateKey.PublicKey().Bytes()

	writer := fixture.newSidecar("sc-tagged-writer", &GkmSidecarFacts{})
	fixture.auth.grant(enclave.sidecarId, world.repoId, sidecar.AclEvsWrite)
	fixture.auth.grant(writer.sidecarId, world.repoId, sidecar.AclEvsWrite)
	enclaveToken := fixture.token(enclave.sidecarId, repoScope(world.repoId, "rw"))
	writerToken := fixture.token(writer.sidecarId, repoScope(world.repoId, "rw"))

	_, enclaveRotate := world.nextGeneration(enclave, world.key1, nil)
	if reply := world.postClaim(enclaveToken, 2, enclaveRotate); reply.Code != http.StatusForbidden {
		t.Fatalf("claim signed by enclave writer: %d", reply.Code)
	}
	if fixture.object("meta-2", GkmGenerationKey(world.groupId, 2)) != nil {
		t.Fatal("a refused claim wrote a generation")
	}

	key, rotate := world.nextGeneration(writer, world.key1, nil)
	checkWrapAbsent := func(recipientId sidecar.Id, recipientKey []byte) {
		t.Helper()
		digest := sha256.Sum256(recipientKey)
		path, err := sidecar.GkmWrapPath(world.groupId, 2, key.Commitment(), sidecar.GkmWrapTypeReader, recipientId.Bytes(), digest[:])
		if err != nil {
			t.Fatal(err)
		}
		if fixture.object("meta-2", path) != nil {
			t.Fatal("a refused wrap wrote a delivery")
		}
	}

	enclaveStaged := world.readerWrap(enclave, key, enclave.sidecarId, publicKey, sidecar.GkmDeliveryStaged, nil, time.Time{})
	if status := world.postWrap(writerToken, 2, gkmTestC8(key), enclaveStaged); status != http.StatusForbidden {
		t.Fatalf("staged wrap signed by enclave writer: %d", status)
	}
	checkWrapAbsent(enclave.sidecarId, publicKey)
	ordinaryStaged := world.readerWrap(writer, key, enclave.sidecarId, publicKey, sidecar.GkmDeliveryStaged, nil, time.Time{})
	if status := world.postWrap(writerToken, 2, gkmTestC8(key), ordinaryStaged); status != http.StatusCreated {
		t.Fatalf("staged wrap to enclave ReaderKey by ordinary writer: %d", status)
	}
	if reply := world.postClaim(writerToken, 2, rotate); reply.Code != http.StatusCreated {
		t.Fatalf("claim signed by ordinary writer: %d", reply.Code)
	}

	reader := world.newReader("sc-late-reader")
	pin := fakeGkmPin(10)
	now = fixture.clock.Now()
	enclaveLate := world.readerWrap(enclave, key, reader.sidecarId, reader.xwingPublicKey, sidecar.GkmDeliveryLate, pin, now)
	if status := world.postWrap(enclaveToken, 2, gkmTestC8(key), enclaveLate); status != http.StatusForbidden {
		t.Fatalf("late wrap signed by enclave writer: %d", status)
	}
	checkWrapAbsent(reader.sidecarId, reader.xwingPublicKey)
	ordinaryLate := world.readerWrap(writer, key, reader.sidecarId, reader.xwingPublicKey, sidecar.GkmDeliveryLate, pin, now)
	if status := world.postWrap(writerToken, 2, gkmTestC8(key), ordinaryLate); status != http.StatusCreated {
		t.Fatalf("late wrap signed by ordinary writer: %d", status)
	}
}
