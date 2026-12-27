// computetest.FakeUsageRecords (CTEST-M15-01; TEEP-5, TEEP-6; DESIGN-COMPUTE §9.7, §4.6): a provider's own record of each
// call it ran, which the broker's billing authority reads by its nonce or id and the daily reconciliation by URnetwork's
// request id. A test may drop a record (Drop), add one for a call nobody made (Add) or make every read fail.
//
// Safe for concurrent use.

package computetest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"time"
)

var (
	// The provider holds no record of the call.
	ErrFakeUsageRecordUnknown = errors.New("computetest: the provider has no usage record of this call")
	// The records are failing (SetFailing).
	ErrFakeUsageRecordsFailing = errors.New("computetest: the provider's usage records are failing")
)

// One call as the provider recorded it.
type FakeUsageRecord struct {
	// The provider's id for it.
	ProviderRequestId string
	// URnetwork's request id, 16 bytes, once a broker named it (FakeUsageRecords.Name); empty before.
	RequestId  []byte
	ModelId    string
	InstanceId string
	// SHA-256 of the one-use nonce a TEE call spent; empty for another call.
	NonceDigest []byte
	// The clear usage billed.
	Usage          *FakeInferenceUsage
	ChargeMicroUsd int64
	Started        time.Time
}

func (self *FakeUsageRecord) clone() *FakeUsageRecord {
	copied := *self
	copied.RequestId = slices.Clone(self.RequestId)
	copied.NonceDigest = slices.Clone(self.NonceDigest)
	if self.Usage != nil {
		usage := *self.Usage
		copied.Usage = &usage
	}
	return &copied
}

// See the file header.
type FakeUsageRecords struct {
	stateLock sync.Mutex
	records   []*FakeUsageRecord
	// the digests of nonces whose call the provider refused before running it
	unservedDigests [][]byte
	failing         bool
	readCount       int
}

func NewFakeUsageRecords() *FakeUsageRecords {
	return &FakeUsageRecords{}
}

// Adds a record as it is: one of a call, or of a request nobody made.
func (self *FakeUsageRecords) Add(record *FakeUsageRecord) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.records = append(self.records, record.clone())
}

// Forgets the record of providerRequestId: whether there was one.
func (self *FakeUsageRecords) Drop(providerRequestId string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	before := len(self.records)
	self.records = slices.DeleteFunc(self.records, func(record *FakeUsageRecord) bool { return record.ProviderRequestId == providerRequestId })
	return len(self.records) < before
}

// Names providerRequestId's record by URnetwork's request id.
func (self *FakeUsageRecords) Name(providerRequestId string, requestId []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, record := range self.records {
		if record.ProviderRequestId == providerRequestId {
			record.RequestId = slices.Clone(requestId)
			return nil
		}
	}
	return ErrFakeUsageRecordUnknown
}

// Makes every read fail, or answer again.
func (self *FakeUsageRecords) SetFailing(failing bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failing = failing
}

// Every record, oldest first, copies; and how many reads the provider answered or failed.
func (self *FakeUsageRecords) All() []*FakeUsageRecord {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	records := []*FakeUsageRecord{}
	for _, record := range self.records {
		records = append(records, record.clone())
	}
	return records
}

func (self *FakeUsageRecords) ReadCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.readCount
}

// The first record holds takes, as one provider read.
func (self *FakeUsageRecords) find(holds func(record *FakeUsageRecord) bool) (*FakeUsageRecord, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readCount += 1
	if self.failing {
		return nil, ErrFakeUsageRecordsFailing
	}
	for _, record := range self.records {
		if holds(record) {
			return record.clone(), nil
		}
	}
	return nil, ErrFakeUsageRecordUnknown
}

// The record of the provider's id, of URnetwork's request id, or of a TEE call by its nonce's SHA-256.
func (self *FakeUsageRecords) ByProviderRequestId(id string) (*FakeUsageRecord, error) {
	return self.find(func(record *FakeUsageRecord) bool { return id != "" && record.ProviderRequestId == id })
}

func (self *FakeUsageRecords) ByRequestId(id []byte) (*FakeUsageRecord, error) {
	return self.find(func(record *FakeUsageRecord) bool { return 0 < len(id) && bytes.Equal(record.RequestId, id) })
}

func (self *FakeUsageRecords) ByNonceDigest(digest []byte) (*FakeUsageRecord, error) {
	return self.find(func(record *FakeUsageRecord) bool { return 0 < len(digest) && bytes.Equal(record.NonceDigest, digest) })
}

// Whether the provider vouches that the call of the nonce with this SHA-256 never ran.
func (self *FakeUsageRecords) Unserved(nonceDigest []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.unservedDigests, func(digest []byte) bool { return bytes.Equal(digest, nonceDigest) })
}

func (self *FakeUsageRecords) unserved(nonce string) {
	digest := sha256.Sum256([]byte(nonce))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unservedDigests = append(self.unservedDigests, digest[:])
}
