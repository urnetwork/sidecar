//go:build !sidecar_http && !ios_extension

// A custom domain's CA account as an admin's desktop makes it and changes its key (DESIGN-DETAILS 17.2.13), against a
// scripted CA and the account route's rules: one account a domain, its creation refused exists for any after it. What
// may not happen is the loss of the account, which the customer's CAA records name and nothing on our side brings
// back: by its own admin deactivating it at a second run, by a new key written over its key, or by a key change read
// as lost while the CA does not answer.

package sidecar

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
)

const tlsCustomAccountTestDomain = "customer.example"

// A CA with accounts alone: each one's key by thumbprint, nil for a deactivated one.
type tlsCustomAccountCa struct {
	TlsAcmeClient
	accounts map[string][]byte
	// what each question of an account answers instead, nil for the CA's own answer
	outage      error
	deactivated []string
	keyChanges  int
	// what a key change alone answers instead, nil for making it
	keyChangeErr error
	// runs at each question of an account, before its answer
	asked func(accountUri string)
	// what the next deactivations answer instead, in order
	deactivateErrs []error
}

// The account of the key, made where there is none unless onlyReturnExisting.
func (self *tlsCustomAccountCa) NewAccount(ctx context.Context, key crypto.Signer, onlyReturnExisting bool) (string, error) {
	if self.outage != nil {
		return "", self.outage
	}
	thumbprint := TlsCustomKeyThumbprint(key.Public().(*ecdsa.PublicKey))
	for uri, accountThumbprint := range self.accounts {
		if bytes.Equal(accountThumbprint, thumbprint) {
			return uri, nil
		}
	}
	if onlyReturnExisting {
		return "", &TlsAcmeProblem{Type: TlsAcmeProblemAccountDoesNotExist, Status: http.StatusBadRequest}
	}
	uri := fmt.Sprintf("https://ca.example/acct/%d", len(self.accounts)+1)
	self.accounts[uri] = thumbprint
	return uri, nil
}

// Whether the account stands and answers to key.
func (self *tlsCustomAccountCa) Account(ctx context.Context, key crypto.Signer, accountUri string) error {
	if self.asked != nil {
		self.asked(accountUri)
	}
	if self.outage != nil {
		return self.outage
	}
	if !bytes.Equal(self.accounts[accountUri], TlsCustomKeyThumbprint(key.Public().(*ecdsa.PublicKey))) {
		return &TlsAcmeProblem{Type: TlsAcmeProblemUnauthorized, Status: http.StatusForbidden}
	}
	return nil
}

// Has the account answer to newKey from then on.
func (self *tlsCustomAccountCa) KeyChange(ctx context.Context, accountUri string, oldKey crypto.Signer, newKey crypto.Signer) error {
	if err := self.Account(ctx, oldKey, accountUri); err != nil {
		return err
	}
	if self.keyChangeErr != nil {
		return self.keyChangeErr
	}
	self.accounts[accountUri] = TlsCustomKeyThumbprint(newKey.Public().(*ecdsa.PublicKey))
	self.keyChanges += 1
	return nil
}

// Closes the account, whose key then opens nothing.
func (self *tlsCustomAccountCa) Deactivate(ctx context.Context, key crypto.Signer, accountUri string) error {
	if 0 < len(self.deactivateErrs) {
		err := self.deactivateErrs[0]
		self.deactivateErrs = self.deactivateErrs[1:]
		return err
	}
	if err := self.Account(ctx, key, accountUri); err != nil {
		return err
	}
	self.accounts[accountUri] = nil
	self.deactivated = append(self.deactivated, accountUri)
	return nil
}

// The account route and the work list over one domain's account row.
type tlsCustomAccountApi struct {
	tlsCustomScriptedApi
	row *TlsCustomAccount
	// the next account operation's answer is lost once the row holds it
	loseAnswer bool
	// what the work list answers instead, nil for the row
	workErr error
	ops     []string
	// whether the account's lock is held, under which no desktop orders
	held bool
	// what an operation answers instead, by its name, the row staying as it is
	refused map[string]error
}

// The account's row, or what the test has the list answer.
func (self *tlsCustomAccountApi) Work(ctx context.Context) (*TlsCertsResult, error) {
	if self.workErr != nil {
		return nil, self.workErr
	}
	result := &TlsCertsResult{}
	if self.row != nil {
		// the row as it stood when it was read
		row := *self.row
		result.Accounts = append(result.Accounts, &row)
	}
	return result, nil
}

// Takes the account's lock.
func (self *tlsCustomAccountApi) Claim(ctx context.Context, args *TlsCustomClaimArgs) (*TlsCustomClaimResult, error) {
	self.held = true
	return &TlsCustomClaimResult{ClaimSeq: 1, LeaseMs: 120_000}, nil
}

// A release gives the account's lock back.
func (self *tlsCustomAccountApi) Progress(ctx context.Context, args *TlsCustomProgressArgs) (*TlsCustomClaimResult, error) {
	if args.Event == TlsCustomEventRelease {
		self.held = false
	}
	return &TlsCustomClaimResult{ClaimSeq: 1, LeaseMs: 120_000}, nil
}

// Does the operation on the row, and loses the answer where the test asks for it.
func (self *tlsCustomAccountApi) Account(ctx context.Context, args *TlsCustomAccountArgs) (*TlsCustomAccount, error) {
	self.ops = append(self.ops, args.Op)
	if err := self.refused[args.Op]; err != nil {
		return nil, err
	}
	switch args.Op {
	case TlsCustomAccountCreate:
		if self.row != nil {
			return nil, &TlsCustomError{Status: http.StatusConflict, Refusal: TlsCustomRefusal{Reason: TlsCustomRefusalExists}}
		}
		self.row = &TlsCustomAccount{Domain: args.Domain, Ca: "letsencrypt", AccountUri: args.AccountUri, KeySeq: 1, KeyThumbprint: args.KeyThumbprint, KeyRepoId: args.KeyRepoId}
	case TlsCustomAccountRollBegin:
		if self.row.NextKeyThumbprint != nil {
			return nil, &TlsCustomError{Status: http.StatusConflict, Refusal: TlsCustomRefusal{Reason: TlsCustomRefusalState}}
		}
		self.row.NextKeyThumbprint, self.row.NextKeyRepoId = args.KeyThumbprint, args.KeyRepoId
	case TlsCustomAccountRollEnd:
		if self.row.NextKeyThumbprint == nil || !bytes.Equal(self.row.NextKeyThumbprint, args.KeyThumbprint) {
			return nil, &TlsCustomError{Status: http.StatusConflict, Refusal: TlsCustomRefusal{Reason: TlsCustomRefusalState}}
		}
		self.row.KeySeq, self.row.KeyThumbprint, self.row.KeyRepoId = self.row.KeySeq+1, self.row.NextKeyThumbprint, self.row.NextKeyRepoId
		self.row.NextKeyThumbprint, self.row.NextKeyRepoId = nil, Id{}
		self.held = false
	case TlsCustomAccountRollAbort:
		self.row.NextKeyThumbprint = nil
		self.row.NextKeyRepoId = Id{}
		self.held = false
	}
	if self.loseAnswer {
		self.loseAnswer = false
		return nil, errTlsCustomTestAnswerLost
	}
	return self.row, nil
}

// An admin's desktop with an empty secret repo, its CA and its routes.
type tlsCustomAccountWorld struct {
	ca      *tlsCustomAccountCa
	api     *tlsCustomAccountApi
	keys    *tlsCustomTestKeys
	orderer *TlsCustomDomainOrderer
	repoId  Id
	alarms  []string
}

// The desktop, with no account at the CA or in the row yet.
func newTlsCustomAccountWorld(t *testing.T) *tlsCustomAccountWorld {
	t.Helper()
	world := &tlsCustomAccountWorld{
		ca:     &tlsCustomAccountCa{accounts: map[string][]byte{}},
		api:    &tlsCustomAccountApi{},
		keys:   &tlsCustomTestKeys{files: map[Id][]byte{}, locals: map[string][]byte{}},
		repoId: NewId(),
	}
	orderer, err := NewTlsCustomDomainOrderer(&TlsCustomDomainOrdererDeps{
		Api:     world.api,
		Acme:    world.ca,
		Devices: &tlsCustomTestDevices{},
		Keys:    world.keys,
		Roots:   []string{"sidecar.example"},
		Clock:   newTlsTestClock(),
		Alarm:   func(name string) { world.alarms = append(world.alarms, name) },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.orderer = orderer
	return world
}

// Creates the test domain's account.
func (self *tlsCustomAccountWorld) create() (*TlsCustomAccount, error) {
	return self.orderer.CreateAccount(context.Background(), tlsCustomAccountTestDomain, self.repoId, 1)
}

// The repo's key file, failing the test when there is none that parses.
func (self *tlsCustomAccountWorld) file(t *testing.T) *TlsCustomKeyFile {
	t.Helper()
	file, err := ParseTlsCustomKeyFile(self.keys.files[self.repoId], tlsCustomAccountTestDomain)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// Puts file in the repo.
func (self *tlsCustomAccountWorld) put(t *testing.T, file *TlsCustomKeyFile) {
	t.Helper()
	data, err := file.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	self.keys.files[self.repoId] = data
}

// A new account key and its thumbprint.
func tlsCustomAccountTestKey(t *testing.T) ([]byte, []byte) {
	t.Helper()
	der, err := NewTlsCustomAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := tlsCustomParseKey(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, TlsCustomKeyThumbprint(&key.PublicKey)
}

// An admin whose creation's answer was lost runs it again, and once more to read the account's CAA record: each run
// answers the one account, which stays alive at the CA under the key its file holds.
func TestTlsCustomAccountCreatedAgainKeepsTheDomainsAccount(t *testing.T) {
	world := newTlsCustomAccountWorld(t)
	world.api.loseAnswer = true
	if _, err := world.create(); !errors.Is(err, errTlsCustomTestAnswerLost) {
		t.Fatalf("a run whose answer was lost: %v", err)
	}
	data := slices.Clone(world.keys.files[world.repoId])
	for run := range 2 {
		account, err := world.create()
		if err != nil || account.AccountUri != world.api.row.AccountUri || account.KeySeq != 1 {
			t.Fatalf("run %d: %+v, %v", run+2, account, err)
		}
	}
	if 0 < len(world.ca.deactivated) || len(world.ca.accounts) != 1 {
		t.Errorf("the CA has %d accounts, deactivated %q", len(world.ca.accounts), world.ca.deactivated)
	}
	if !bytes.Equal(world.keys.files[world.repoId], data) {
		t.Error("a later run changed the account's key file")
	}
	key, err := tlsCustomParseKey(world.file(t).Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.ca.Account(context.Background(), key, world.api.row.AccountUri); err != nil {
		t.Errorf("the file's key at the CA: %v", err)
	}
}

// A creation another admin's got ahead of ends its own account at the CA and no other. While the work list does not
// say whose the domain's account is, nothing is ended. A later creation, the domain's row gone, makes a new account
// rather than registering the one the CA ended.
func TestTlsCustomAccountLostToAnotherAdminEndsItsOwnAlone(t *testing.T) {
	world := newTlsCustomAccountWorld(t)
	_, thumbprint := tlsCustomAccountTestKey(t)
	other := &TlsCustomAccount{Domain: tlsCustomAccountTestDomain, AccountUri: "https://ca.example/acct/other", KeySeq: 1, KeyThumbprint: thumbprint, KeyRepoId: NewId()}
	world.ca.accounts[other.AccountUri] = thumbprint
	world.api.row = other
	world.api.workErr = errors.New("no answer")
	if _, err := world.create(); !errors.Is(err, world.api.workErr) || 0 < len(world.ca.deactivated) {
		t.Fatalf("with no work list: %v, deactivated %q", err, world.ca.deactivated)
	}
	world.api.workErr = nil
	if _, err := world.create(); !errors.Is(err, ErrTlsCustomAccountExists) {
		t.Fatalf("a lost race: %v", err)
	}
	own := world.file(t).AccountUri
	if !slices.Equal(world.ca.deactivated, []string{own}) || own == other.AccountUri {
		t.Fatalf("deactivated %q, this run's account %s", world.ca.deactivated, own)
	}
	world.api.row = nil
	account, err := world.create()
	if err != nil || account.AccountUri == own {
		t.Fatalf("a creation after a lost one: %+v, %v", account, err)
	}
	if world.ca.accounts[account.AccountUri] == nil {
		t.Error("the account made is not alive at the CA")
	}
}

// A creation finds the domain's own key file, at a later key sequence, where the row is not shown to it. The CA not
// answering leaves the file as it is, since it may hold a live account's only keys. The CA answering for a key of it,
// the current one or the next, keeps that account and that key, at key sequence 1 under the new row.
func TestTlsCustomAccountCreateNeverOverwritesALiveKey(t *testing.T) {
	for _, moved := range []bool{false, true} {
		world := newTlsCustomAccountWorld(t)
		der, thumbprint := tlsCustomAccountTestKey(t)
		nextDer, nextThumbprint := tlsCustomAccountTestKey(t)
		uri := "https://ca.example/acct/9"
		liveDer, liveThumbprint := der, thumbprint
		if moved {
			liveDer, liveThumbprint = nextDer, nextThumbprint
		}
		world.ca.accounts[uri] = liveThumbprint
		world.put(t, &TlsCustomKeyFile{
			Format: tlsCustomKeyFileFormat, Domain: tlsCustomAccountTestDomain, Ca: "letsencrypt", AccountUri: uri, KeySeq: 3, Key: der,
			Next: &TlsCustomKeyFileNext{KeySeq: 4, Key: nextDer}, ShrunkAt: 7,
		})
		data := slices.Clone(world.keys.files[world.repoId])
		for _, outage := range []error{context.DeadlineExceeded, &TlsAcmeProblem{Type: "serverInternal", Status: http.StatusInternalServerError}} {
			world.ca.outage = outage
			if _, err := world.create(); !errors.Is(err, outage) {
				t.Errorf("next made %t, a CA answering %v: %v", moved, outage, err)
			}
		}
		if !bytes.Equal(world.keys.files[world.repoId], data) || 0 < len(world.api.ops) {
			t.Fatalf("next made %t: the file changed, or the row was asked for (%q), while the CA did not answer", moved, world.api.ops)
		}
		world.ca.outage = nil
		account, err := world.create()
		if err != nil || account.AccountUri != uri {
			t.Fatalf("next made %t: %+v, %v", moved, account, err)
		}
		file := world.file(t)
		if file.KeySeq != 1 || file.Next != nil || !bytes.Equal(file.Key, liveDer) || file.ShrunkAt != 7 {
			t.Errorf("next made %t: the file at key sequence %d does not hold the account's key alone", moved, file.KeySeq)
		}
		if key, keySeq := file.KeyFor(account); key == nil || keySeq != 1 {
			t.Errorf("next made %t: the file's key is not the row's", moved)
		}
	}
}

// A world whose row and file are in the middle of a key change, the CA still on the current key.
func newTlsCustomKeyChangeWorld(t *testing.T) *tlsCustomAccountWorld {
	t.Helper()
	world := newTlsCustomAccountWorld(t)
	if _, err := world.create(); err != nil {
		t.Fatal(err)
	}
	nextDer, nextThumbprint := tlsCustomAccountTestKey(t)
	file := world.file(t)
	file.Next = &TlsCustomKeyFileNext{KeySeq: 2, Key: nextDer}
	world.put(t, file)
	world.api.row.NextKeyThumbprint = nextThumbprint
	world.api.row.NextKeyRepoId = world.repoId
	world.api.ops = nil
	return world
}

// A key change resumed while the CA does not answer is neither made again, nor given up, nor lost: the next pass asks
// again. Only the CA refusing the current key and the next loses the account.
func TestTlsCustomKeyChangeIsLostOnlyWhenTheCaRefusesBothKeys(t *testing.T) {
	ctx := context.Background()
	world := newTlsCustomKeyChangeWorld(t)
	for _, outage := range []error{
		context.DeadlineExceeded,
		&TlsAcmeProblem{Type: "serverInternal", Status: http.StatusInternalServerError},
		&TlsAcmeProblem{Type: TlsAcmeProblemRateLimited, Status: http.StatusTooManyRequests},
	} {
		world.ca.outage = outage
		if err := world.orderer.RollAccount(ctx, world.api.row, &tlsCustomTestRepos{}); !errors.Is(err, outage) {
			t.Errorf("a CA answering %v: %v", outage, err)
		}
		if world.api.held {
			t.Errorf("a CA answering %v: the account's lock is still held, and no desktop orders", outage)
		}
	}
	if 0 < len(world.alarms) || 0 < len(world.api.ops) {
		t.Fatalf("while the CA did not answer: alarms %q, account operations %q", world.alarms, world.api.ops)
	}
	world.ca.outage = nil
	world.ca.accounts[world.api.row.AccountUri] = nil
	if err := world.orderer.RollAccount(ctx, world.api.row, &tlsCustomTestRepos{}); !errors.Is(err, ErrTlsCustomKeyUnavailable) {
		t.Errorf("both keys refused: %v", err)
	}
	if !slices.Equal(world.alarms, []string{TlsCustomAlarmAccountLost}) {
		t.Errorf("both keys refused: alarms %q", world.alarms)
	}
}

// A file whose next key is not the one the row records, another change's, never moves the CA to it: the row would name
// a key nobody holds. The recorded change is given up, and the next pass begins one anew.
func TestTlsCustomKeyChangeNeverMovesToAKeyTheRowDoesNotRecord(t *testing.T) {
	world := newTlsCustomKeyChangeWorld(t)
	_, recorded := tlsCustomAccountTestKey(t)
	world.api.row.NextKeyThumbprint = recorded
	if err := world.orderer.RollAccount(context.Background(), world.api.row, &tlsCustomTestRepos{}); err != nil {
		t.Fatal(err)
	}
	if world.ca.keyChanges != 0 || !slices.Equal(world.api.ops, []string{TlsCustomAccountRollAbort}) {
		t.Errorf("%d key changes at the CA, account operations %q", world.ca.keyChanges, world.api.ops)
	}
}

// A creation writes no key where it could not tell that none stands: a secret repo whose store does not answer, and a
// file of a format this build doesn't read, may hold the only keys of the domain's account.
func TestTlsCustomAccountCreateLeavesAFileItCannotRead(t *testing.T) {
	world := newTlsCustomAccountWorld(t)
	if _, err := world.create(); err != nil {
		t.Fatal(err)
	}
	made := slices.Clone(world.keys.files[world.repoId])
	// the row is one this desktop isn't shown, and its local copy is another's
	world.api.row, world.keys.locals = nil, map[string][]byte{}
	world.keys.unread = ErrTlsCustomKeyUnavailable
	if _, err := world.create(); !errors.Is(err, ErrTlsCustomKeyUnavailable) {
		t.Errorf("with the repo's store away: %v", err)
	}
	world.keys.unread = nil
	if !bytes.Equal(world.keys.files[world.repoId], made) || len(world.ca.accounts) != 1 {
		t.Fatalf("with the repo's store away the file changed, or the CA has %d accounts", len(world.ca.accounts))
	}
	later := []byte(`{"format":2,"domain":"customer.example"}`)
	world.keys.files[world.repoId] = later
	if _, err := world.create(); err == nil || !bytes.Equal(world.keys.files[world.repoId], later) || len(world.ca.accounts) != 1 {
		t.Errorf("over a later build's file: %v, the CA has %d accounts", err, len(world.ca.accounts))
	}
}

// The domain's account outlives its secret repo in this desktop's own copy of its key file: a creation into another repo
// goes on from that copy, and asks the CA for a new account only once it takes neither of its keys.
func TestTlsCustomAccountCreateGoesOnFromTheLocalCopy(t *testing.T) {
	world := newTlsCustomAccountWorld(t)
	first, err := world.create()
	if err != nil {
		t.Fatal(err)
	}
	local := slices.Clone(world.keys.locals[tlsCustomAccountTestDomain])
	// the domain was removed with its row, and its repo went with the member who owned it
	delete(world.keys.files, world.repoId)
	world.api.row, world.repoId = nil, NewId()
	world.ca.outage = context.DeadlineExceeded
	if _, err := world.create(); !errors.Is(err, world.ca.outage) || !bytes.Equal(world.keys.locals[tlsCustomAccountTestDomain], local) {
		t.Fatalf("a CA that does not answer: %v, or the local copy changed", err)
	}
	world.ca.outage = nil
	again, err := world.create()
	if err != nil || again.AccountUri != first.AccountUri || len(world.ca.accounts) != 1 {
		t.Fatalf("%+v, %v, the CA has %d accounts", again, err, len(world.ca.accounts))
	}
	if key, _ := world.file(t).KeyFor(again); key == nil {
		t.Error("the new repo's file does not hold the account's key")
	}
	// ended at the CA, it is no account to go on from
	delete(world.keys.files, world.repoId)
	world.api.row, world.ca.accounts[first.AccountUri] = nil, nil
	if account, err := world.create(); err != nil || account.AccountUri == first.AccountUri {
		t.Fatalf("after the account ended: %+v, %v", account, err)
	}
}

// A creation from the file of the domain's row before it ends between the new row, at key sequence 1, and the file's own
// new number, where the file is at another: the file still orders for the account, since its key is the row's, and the
// next run numbers it. A key the row does not name is none of its keys at any number.
func TestTlsCustomKeyFileLeftAtAnotherSequenceStillOrders(t *testing.T) {
	ctx := context.Background()
	for _, moved := range []bool{false, true} {
		world := newTlsCustomAccountWorld(t)
		der, thumbprint := tlsCustomAccountTestKey(t)
		nextDer, nextThumbprint := tlsCustomAccountTestKey(t)
		if moved {
			thumbprint = nextThumbprint
		}
		uri := "https://ca.example/acct/9"
		world.ca.accounts[uri] = thumbprint
		world.put(t, &TlsCustomKeyFile{
			Format: tlsCustomKeyFileFormat, Domain: tlsCustomAccountTestDomain, Ca: "letsencrypt", AccountUri: uri, KeySeq: 3, Key: der,
			Next: &TlsCustomKeyFileNext{KeySeq: 4, Key: nextDer}, ShrunkAt: 7,
		})
		world.api.loseAnswer = true
		if _, err := world.create(); !errors.Is(err, errTlsCustomTestAnswerLost) {
			t.Fatal(err)
		}
		if held := world.file(t); held.KeySeq != 3 {
			t.Fatalf("the file is at key sequence %d before the row is known", held.KeySeq)
		}
		file, key, keySeq, err := world.orderer.accountKey(ctx, world.api.row)
		if err != nil || keySeq != 1 || file.KeySeq != 1 || file.Next != nil || !bytes.Equal(TlsCustomKeyThumbprint(&key.PublicKey), thumbprint) {
			t.Fatalf("next made %t: the file answers key sequence %d, %v", moved, keySeq, err)
		}
		if account, err := world.create(); err != nil || account.AccountUri != uri {
			t.Fatalf("next made %t: the next run %+v, %v", moved, account, err)
		}
		if key, _ := world.file(t).KeyFor(world.api.row); key == nil || world.file(t).ShrunkAt != 7 {
			t.Errorf("next made %t: the repo's file is still at another number", moved)
		}
		_, world.api.row.KeyThumbprint = tlsCustomAccountTestKey(t)
		if _, _, _, err := world.orderer.accountKey(ctx, world.api.row); !errors.Is(err, ErrTlsCustomKeyUnavailable) {
			t.Errorf("next made %t: a key the row does not name: %v", moved, err)
		}
	}
}

// A desktop with an older copy of the key file finds the change made at the CA while the repo does not read: the next key
// may stand there, so nothing is lost yet, and once the repo reads the change goes on to its end.
func TestTlsCustomKeyChangeIsNotLostWhileTheNextKeyIsUnread(t *testing.T) {
	ctx := context.Background()
	world := newTlsCustomKeyChangeWorld(t)
	older := world.file(t)
	older.Next = nil
	data, err := older.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	world.keys.locals[tlsCustomAccountTestDomain] = data
	world.ca.accounts[world.api.row.AccountUri] = world.api.row.NextKeyThumbprint
	world.keys.unread = ErrTlsCustomKeyUnavailable
	if err := world.orderer.RollAccount(ctx, world.api.row, &tlsCustomTestRepos{}); !errors.Is(err, ErrTlsCustomKeyUnavailable) || 0 < len(world.alarms) || 0 < len(world.api.ops) {
		t.Fatalf("with the repo away: %v, alarms %q, account operations %q", err, world.alarms, world.api.ops)
	}
	world.keys.unread = nil
	world.keys.locals = map[string][]byte{}
	if err := world.orderer.RollAccount(ctx, world.api.row, &tlsCustomTestRepos{}); err != nil || !slices.Equal(world.api.ops, []string{TlsCustomAccountRollEnd}) {
		t.Fatalf("with the repo back: %v, account operations %q", err, world.api.ops)
	}
	if held := world.file(t); held.KeySeq != 2 || held.Next != nil || 0 < len(world.alarms) {
		t.Errorf("the change ended at key sequence %d, alarms %q", held.KeySeq, world.alarms)
	}
}

// A key file that a later build wrote, which this one does not read, may hold the next key: a desktop not updated yet calls
// no account lost over it, and goes on with the change once it reads the file.
func TestTlsCustomKeyChangeIsNotLostOverALaterBuildsKeyFile(t *testing.T) {
	ctx := context.Background()
	world := newTlsCustomKeyChangeWorld(t)
	file, older, later := world.file(t), world.file(t), world.file(t)
	older.Next = nil
	data, err := older.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	world.keys.locals[tlsCustomAccountTestDomain] = data
	world.ca.accounts[world.api.row.AccountUri] = world.api.row.NextKeyThumbprint
	later.Format += 1
	world.put(t, later)
	if err := world.orderer.RollAccount(ctx, world.api.row, &tlsCustomTestRepos{}); err == nil || 0 < len(world.alarms) || 0 < len(world.api.ops) {
		t.Fatalf("with a later build's file in the repo: %v, alarms %q, account operations %q", err, world.alarms, world.api.ops)
	}
	world.put(t, file)
	if err := world.orderer.RollAccount(ctx, world.api.row, &tlsCustomTestRepos{}); err != nil || 0 < len(world.alarms) || !slices.Equal(world.api.ops, []string{TlsCustomAccountRollEnd}) {
		t.Errorf("with a file this build reads: %v, alarms %q, account operations %q", err, world.alarms, world.api.ops)
	}
}

// Key repos of this user's own, with no change due.
type tlsCustomOwnRepos struct{}

// Never due, and known to be.
func (self tlsCustomOwnRepos) RolloverDue(repoId Id, shrunkAt uint64) (bool, bool) {
	return false, true
}

// The repo itself, at its first generation.
func (self tlsCustomOwnRepos) RollTarget(ctx context.Context, repoId Id) (Id, uint64, error) {
	return repoId, 1, nil
}

// This user's own key repos, whose holders last shrank at shrunkAt, with no change due for the file as it stands.
type tlsCustomShrunkRepos struct {
	tlsCustomOwnRepos
	shrunkAt uint64
}

func (self tlsCustomShrunkRepos) RollTarget(ctx context.Context, repoId Id) (Id, uint64, error) {
	return repoId, self.shrunkAt, nil
}

// A key change ends between the file with the next key and the row's record of it. The file reads as made since its
// holders shrank, so no change is due any more, and yet the change goes on at each pass, with the key that stands, until
// the CA takes it: the holder who was removed would keep the account's key otherwise. A key staged before another holder
// was removed isn't used, since that holder may have read it.
func TestTlsCustomKeyChangeGoesOnFromTheFileAlone(t *testing.T) {
	ctx := context.Background()
	for _, shrunk := range []bool{false, true} {
		world := newTlsCustomAccountWorld(t)
		if _, err := world.create(); err != nil {
			t.Fatal(err)
		}
		world.orderer.deps.Repos = tlsCustomOwnRepos{}
		noAnswer := errors.New("no answer")
		world.api.refused = map[string]error{TlsCustomAccountRollBegin: noAnswer}
		if err := world.orderer.RollAccount(ctx, world.api.row, tlsCustomOwnRepos{}); !errors.Is(err, noAnswer) {
			t.Fatal(err)
		}
		staged, stagedData := world.file(t), slices.Clone(world.keys.files[world.repoId])
		if staged.Next == nil || world.ca.keyChanges != 0 {
			t.Fatalf("the file holds no next key, or the CA made %d changes", world.ca.keyChanges)
		}
		statuses, err := world.orderer.AccountStatus(ctx, "", tlsCustomOwnRepos{})
		if err != nil || len(statuses) != 1 || !statuses[0].InFlight || statuses[0].RolloverDue {
			t.Errorf("the change's status: %+v, %v", statuses, err)
		}
		if report, err := world.orderer.RunOnce(ctx); err != nil || 0 < len(report.Rolled) || !bytes.Equal(world.keys.files[world.repoId], stagedData) {
			t.Errorf("a pass the row does not answer: %+v, %v, or another key was staged", report, err)
		}
		world.api.refused = nil
		if shrunk {
			world.orderer.deps.Repos = tlsCustomShrunkRepos{shrunkAt: 2}
		}
		report, err := world.orderer.RunOnce(ctx)
		if err != nil || !slices.Equal(report.Rolled, []string{tlsCustomAccountTestDomain}) || world.api.row.KeySeq != 2 || world.ca.keyChanges != 1 {
			t.Fatalf("a holder removed since %t: %+v, %v, the row at key sequence %d, %d changes at the CA", shrunk, report, err, world.api.row.KeySeq, world.ca.keyChanges)
		}
		file := world.file(t)
		if key, _ := file.KeyFor(world.api.row); key == nil || file.Next != nil {
			t.Errorf("a holder removed since %t: the file does not hold the account's key alone", shrunk)
		}
		if bytes.Equal(file.Key, staged.Next.Key) == shrunk {
			t.Errorf("a holder removed since %t: the account is on the key staged before %t", shrunk, !shrunk)
		}
		statuses, err = world.orderer.AccountStatus(ctx, "", tlsCustomOwnRepos{})
		if err != nil || len(statuses) != 1 || statuses[0].InFlight || statuses[0].KeySeq != 2 {
			t.Errorf("the ended change's status: %+v, %v", statuses, err)
		}
	}
}

// The CA made the change after the row gave it up: the key file alone holds the account's key, and the next pass has
// the row record it and ends the change.
func TestTlsCustomKeyChangeTheRowGaveUpEndsOnceTheCaMadeIt(t *testing.T) {
	world := newTlsCustomKeyChangeWorld(t)
	world.orderer.deps.Repos = tlsCustomOwnRepos{}
	world.ca.accounts[world.api.row.AccountUri] = world.api.row.NextKeyThumbprint
	next := world.file(t).Next.Key
	world.api.row.NextKeyThumbprint, world.api.row.NextKeyRepoId = nil, Id{}
	report, err := world.orderer.RunOnce(context.Background())
	if err != nil || !slices.Equal(report.Rolled, []string{tlsCustomAccountTestDomain}) || !slices.Equal(world.api.ops, []string{TlsCustomAccountRollBegin, TlsCustomAccountRollEnd}) {
		t.Fatalf("%+v, %v, account operations %q", report, err, world.api.ops)
	}
	if file := world.file(t); world.api.row.KeySeq != 2 || file.KeySeq != 2 || file.Next != nil || !bytes.Equal(file.Key, next) || 0 < len(world.alarms) {
		t.Errorf("the row at key sequence %d, the file at %d, alarms %q", world.api.row.KeySeq, file.KeySeq, world.alarms)
	}
}

// A due change begins nothing while the repo its next key would stand in does not read, its store's holder away: each
// poll would leave one more key file in this device's queue. The account's lock is free meanwhile.
func TestTlsCustomKeyChangeStagesNoKeyWhereTheRepoDoesNotRead(t *testing.T) {
	ctx := context.Background()
	world := newTlsCustomAccountWorld(t)
	if _, err := world.create(); err != nil {
		t.Fatal(err)
	}
	held, local := slices.Clone(world.keys.files[world.repoId]), slices.Clone(world.keys.locals[tlsCustomAccountTestDomain])
	world.api.ops = nil
	world.keys.unread = ErrTlsCustomKeyUnavailable
	if err := world.orderer.RollAccount(ctx, world.api.row, tlsCustomOwnRepos{}); !errors.Is(err, ErrTlsCustomKeyUnavailable) || world.api.held || 0 < len(world.api.ops) {
		t.Errorf("%v, the lock held %t, account operations %q", err, world.api.held, world.api.ops)
	}
	if !bytes.Equal(world.keys.files[world.repoId], held) || !bytes.Equal(world.keys.locals[tlsCustomAccountTestDomain], local) || 0 < len(world.alarms) {
		t.Errorf("a key file was written, or alarms %q", world.alarms)
	}
	world.keys.unread = nil
	if err := world.orderer.RollAccount(ctx, world.api.row, tlsCustomOwnRepos{}); err != nil || world.api.row.KeySeq != 2 {
		t.Errorf("with the repo back: %v, the row at key sequence %d", err, world.api.row.KeySeq)
	}
}

// A key change that ends on an error leaves the account's lock free, or no desktop would order while it is tried again
// each poll: one that can't begin, its key's repo another member's, and one the CA refuses. One the CA did not answer
// may be made yet, and keeps the lock until its lease ends.
func TestTlsCustomKeyChangeThatEndsShortFreesTheLock(t *testing.T) {
	for _, c := range []struct {
		name  string
		repos TlsCustomKeyRepos
		err   error
		held  bool
	}{
		{name: "another member's repo", repos: &tlsCustomTestRepos{}, err: ErrTlsCustomRollTarget},
		{name: "refused", repos: tlsCustomOwnRepos{}, err: &TlsAcmeProblem{Type: TlsAcmeProblemRateLimited, Status: http.StatusTooManyRequests}},
		{name: "no answer", repos: tlsCustomOwnRepos{}, err: context.DeadlineExceeded, held: true},
		{name: "the CA's own failure", repos: tlsCustomOwnRepos{}, err: &TlsAcmeProblem{Type: "serverInternal", Status: http.StatusInternalServerError}, held: true},
	} {
		world := newTlsCustomAccountWorld(t)
		if _, err := world.create(); err != nil {
			t.Fatal(err)
		}
		world.ca.keyChangeErr = c.err
		if err := world.orderer.RollAccount(context.Background(), world.api.row, c.repos); !errors.Is(err, c.err) || world.api.held != c.held {
			t.Errorf("%s: %v, the lock held %t", c.name, err, world.api.held)
		}
	}
}

// A desktop reads the row, and another then begins a change the CA makes. The first one's claim finds the row as it
// stands now: with the repo not reading, it begins no change of its own over the only file that holds the account's key.
func TestTlsCustomKeyChangeReadsTheRowUnderItsClaim(t *testing.T) {
	world := newTlsCustomKeyChangeWorld(t)
	read := *world.api.row
	read.NextKeyThumbprint, read.NextKeyRepoId = nil, Id{}
	older := world.file(t)
	older.Next = nil
	data, err := older.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	world.keys.locals[tlsCustomAccountTestDomain] = data
	world.keys.unread = ErrTlsCustomKeyUnavailable
	world.ca.accounts[read.AccountUri] = world.api.row.NextKeyThumbprint
	held := slices.Clone(world.keys.files[world.repoId])
	if err := world.orderer.RollAccount(context.Background(), &read, tlsCustomOwnRepos{}); !errors.Is(err, ErrTlsCustomKeyUnavailable) || !bytes.Equal(world.keys.files[world.repoId], held) {
		t.Errorf("%v, or the repo's file changed", err)
	}
	// ended by the other desktop, the change is not this one's to go on with
	world.api.row.KeySeq = 2
	if err := world.orderer.RollAccount(context.Background(), &read, tlsCustomOwnRepos{}); !errors.Is(err, errTlsCustomRollMoved) || world.api.held {
		t.Errorf("%v, the lock held %t", err, world.api.held)
	}
}

// Two of an admin's desktops made the domain's account at once, and the one the row does not name wrote the repo's file
// last. The other puts its own back at its next pass, so every orderer reads the key again, but not while the CA does
// not answer, nor over the keys of an account that is alive.
func TestTlsCustomAccountKeyFileIsPutBackOverALostCreations(t *testing.T) {
	ctx := context.Background()
	world := newTlsCustomAccountWorld(t)
	world.orderer.deps.Repos = tlsCustomOwnRepos{}
	if _, err := world.create(); err != nil {
		t.Fatal(err)
	}
	made := slices.Clone(world.keys.files[world.repoId])
	der, thumbprint := tlsCustomAccountTestKey(t)
	uri := "https://ca.example/acct/other"
	world.ca.accounts[uri] = thumbprint
	world.put(t, &TlsCustomKeyFile{Format: tlsCustomKeyFileFormat, Domain: tlsCustomAccountTestDomain, Ca: "letsencrypt", AccountUri: uri, KeySeq: 1, Key: der})
	other := slices.Clone(world.keys.files[world.repoId])
	pass := func(want []byte, when string) {
		t.Helper()
		if _, err := world.orderer.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(world.keys.files[world.repoId], want) {
			t.Errorf("%s: the repo holds another file", when)
		}
	}
	pass(other, "the other account alive")
	world.ca.accounts[uri] = nil
	world.ca.outage = context.DeadlineExceeded
	pass(other, "no answer from the CA")
	world.ca.outage = nil
	pass(made, "the other account ended")
}

// The repo's file gives no key of the account in two more ways: a creation that lost ended before its account was named,
// and the repo was put back to a day before the key changed. This desktop's own copy goes back over either.
func TestTlsCustomAccountKeyFileIsPutBackOverAFileOfNoUse(t *testing.T) {
	ctx := context.Background()
	unnamed := newTlsCustomAccountWorld(t)
	if _, err := unnamed.create(); err != nil {
		t.Fatal(err)
	}
	unnamedMade := slices.Clone(unnamed.keys.files[unnamed.repoId])
	der, _ := tlsCustomAccountTestKey(t)
	unnamed.put(t, &TlsCustomKeyFile{Format: tlsCustomKeyFileFormat, Domain: tlsCustomAccountTestDomain, Ca: "letsencrypt", KeySeq: 1, Key: der})

	earlier := newTlsCustomAccountWorld(t)
	if _, err := earlier.create(); err != nil {
		t.Fatal(err)
	}
	first := slices.Clone(earlier.keys.files[earlier.repoId])
	if err := earlier.orderer.RollAccount(ctx, earlier.api.row, tlsCustomOwnRepos{}); err != nil {
		t.Fatal(err)
	}
	earlierMade := slices.Clone(earlier.keys.files[earlier.repoId])
	if bytes.Equal(earlierMade, first) || earlier.api.row.KeySeq != 2 {
		t.Fatalf("the key did not change: the row is at key sequence %d", earlier.api.row.KeySeq)
	}
	earlier.keys.files[earlier.repoId] = first

	for _, c := range []struct {
		name  string
		world *tlsCustomAccountWorld
		made  []byte
	}{
		{name: "a creation's with no account", world: unnamed, made: unnamedMade},
		{name: "one from before the key change", world: earlier, made: earlierMade},
	} {
		c.world.orderer.deps.Repos = tlsCustomOwnRepos{}
		held := slices.Clone(c.world.keys.files[c.world.repoId])
		c.world.ca.outage = context.DeadlineExceeded
		if _, err := c.world.orderer.RunOnce(ctx); err != nil || !bytes.Equal(c.world.keys.files[c.world.repoId], held) {
			t.Errorf("%s, no answer from the CA: %v, or the file changed", c.name, err)
		}
		c.world.ca.outage = nil
		if _, err := c.world.orderer.RunOnce(ctx); err != nil || !bytes.Equal(c.world.keys.files[c.world.repoId], c.made) {
			t.Errorf("%s: %v, or this desktop's copy was not put back", c.name, err)
		}
	}
}

// The repo is put back to a day before a key change that has not ended, and holds the current key alone. The desktop that
// began the change still holds the next one in its own copy, which no read of the repo's file writes over: the change
// goes on to its end wherever it stood, the CA asked to require the next key only once the repo holds it again.
func TestTlsCustomKeyChangeGoesOnOverARepoPutBack(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		// the CA made the change, and the file was written with the next key as its own
		made    bool
		written bool
	}{
		{name: "the CA not asked yet"},
		{name: "the CA's change made", made: true},
		{name: "the file at the next key", made: true, written: true},
	} {
		world := newTlsCustomKeyChangeWorld(t)
		world.orderer.deps.Repos = tlsCustomOwnRepos{}
		held, earlier := world.file(t), world.file(t)
		next := held.Next.Key
		earlier.Next = nil
		if c.made {
			world.ca.accounts[world.api.row.AccountUri] = world.api.row.NextKeyThumbprint
		}
		if c.written {
			held.KeySeq, held.Key, held.Next = 2, next, nil
		}
		local, err := held.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		world.keys.locals[tlsCustomAccountTestDomain] = local
		world.put(t, earlier)
		// the last question of an account before the CA changes its key is the change's own
		repoHeldNext := false
		world.ca.asked = func(accountUri string) {
			file, err := ParseTlsCustomKeyFile(world.keys.files[world.repoId], tlsCustomAccountTestDomain)
			repoHeldNext = err == nil && file.Next != nil && bytes.Equal(file.Next.Key, next)
		}

		// a person looks at the account first, which reads the file too
		if statuses, err := world.orderer.AccountStatus(ctx, "", tlsCustomOwnRepos{}); err != nil || len(statuses) != 1 || statuses[0].KeySeq == 0 {
			t.Fatalf("%s: the status %+v, %v", c.name, statuses, err)
		}
		for range 2 {
			if _, err := world.orderer.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if 0 < len(world.alarms) || world.api.row.KeySeq != 2 || slices.Contains(world.api.ops, TlsCustomAccountRollAbort) {
			t.Fatalf("%s: alarms %q, the row at key sequence %d, account operations %q", c.name, world.alarms, world.api.row.KeySeq, world.api.ops)
		}
		file := world.file(t)
		if key, _ := file.KeyFor(world.api.row); key == nil || !bytes.Equal(file.Key, next) || file.Next != nil {
			t.Errorf("%s: the repo's file does not hold the next key alone", c.name)
		}
		if !c.made && (world.ca.keyChanges != 1 || !repoHeldNext) {
			t.Errorf("%s: %d changes at the CA, the next key in the repo as it was asked %t", c.name, world.ca.keyChanges, repoHeldNext)
		}
	}
}

// While the CA answers for the keys, another desktop puts the file back and begins a key change, whose next key stands
// in that file alone: it is not written over, and neither is a file of a format this build does not read.
func TestTlsCustomAccountKeyFileIsNotPutBackOverAChange(t *testing.T) {
	ctx := context.Background()
	world := newTlsCustomAccountWorld(t)
	world.orderer.deps.Repos = tlsCustomOwnRepos{}
	if _, err := world.create(); err != nil {
		t.Fatal(err)
	}
	begun := world.file(t)
	nextDer, _ := tlsCustomAccountTestKey(t)
	begun.Next = &TlsCustomKeyFileNext{KeySeq: 2, Key: nextDer}
	begunData, err := begun.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	der, _ := tlsCustomAccountTestKey(t)
	uri := "https://ca.example/acct/other"
	world.ca.accounts[uri] = nil
	world.put(t, &TlsCustomKeyFile{Format: tlsCustomKeyFileFormat, Domain: tlsCustomAccountTestDomain, Ca: "letsencrypt", AccountUri: uri, KeySeq: 1, Key: der})
	world.ca.asked = func(accountUri string) {
		if accountUri == uri {
			world.keys.files[world.repoId] = begunData
		}
	}
	if _, _, _, err := world.orderer.accountKey(ctx, world.api.row); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(world.keys.files[world.repoId], begunData) {
		t.Error("the file of another desktop's key change was written over")
	}
	world.ca.asked = nil
	later := []byte(`{"format":2,"domain":"customer.example"}`)
	world.keys.files[world.repoId] = later
	if _, _, _, err := world.orderer.accountKey(ctx, world.api.row); err != nil || !bytes.Equal(world.keys.files[world.repoId], later) {
		t.Errorf("%v, or a later build's file was written over", err)
	}
}

// A creation that lost ends its own account though the CA's first answers do not come: no later run would, and while
// the CA takes its key the file that holds it stays in the place of the domain's own.
func TestTlsCustomAccountLostEndsItsOwnThoughTheCaIsSlow(t *testing.T) {
	world := newTlsCustomAccountWorld(t)
	world.orderer.clock = &tlsCustomTestClock{now: world.orderer.clock.Now()}
	_, thumbprint := tlsCustomAccountTestKey(t)
	other := &TlsCustomAccount{Domain: tlsCustomAccountTestDomain, AccountUri: "https://ca.example/acct/other", KeySeq: 1, KeyThumbprint: thumbprint, KeyRepoId: NewId()}
	world.ca.accounts[other.AccountUri] = thumbprint
	world.api.row = other
	world.ca.deactivateErrs = []error{context.DeadlineExceeded, &TlsAcmeProblem{Type: "serverInternal", Status: http.StatusInternalServerError}}
	if _, err := world.create(); !errors.Is(err, ErrTlsCustomAccountExists) {
		t.Fatal(err)
	}
	if own := world.file(t).AccountUri; !slices.Equal(world.ca.deactivated, []string{own}) || own == other.AccountUri {
		t.Errorf("deactivated %q, this run's account %s", world.ca.deactivated, own)
	}
	// a CA that never answers holds the creation no longer than its tries
	world.ca.deactivated, world.ca.deactivateErrs = nil, slices.Repeat([]error{context.DeadlineExceeded}, 9)
	world.keys.files, world.keys.locals = map[Id][]byte{}, map[string][]byte{}
	if _, err := world.create(); !errors.Is(err, ErrTlsCustomAccountExists) || len(world.ca.deactivateErrs) != 9-DefaultTlsCustomSettings().DeactivateTryCount {
		t.Errorf("%v, %d answers left of 9", err, len(world.ca.deactivateErrs))
	}
}
