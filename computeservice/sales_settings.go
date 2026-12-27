// What asking and answering whether a network's credit can be spent take (sales_ask.go, sales_answer.go): every limit of
// both ends, since the seller that asks and the broker that answers share them. Each is set only by
// DefaultComputeSalesSettings.

package computeservice

import (
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

// See the file header.
type ComputeSalesSettings struct {
	// The oldest answer a payment opens on, from when the broker began to read. Under a minute with ClockSkewMax, so a
	// service that closed takes no new payment a minute later.
	PayMaxAge time.Duration
	// The oldest answer a price page shows while a newer one is asked for.
	ShowMaxAge time.Duration
	// The age past which an answer in use is asked for again, and the least time between two answers for a network.
	RefreshAge time.Duration
	// How far a broker's clock may run ahead of a seller's: an answer from further ahead is none.
	ClockSkewMax time.Duration
	// How long a seller with no answer it may use waits for one, looking every PollInterval.
	WaitTimeout  time.Duration
	PollInterval time.Duration
	// How long a question stands, during which no other is asked for its network.
	QuestionTtl time.Duration
	// How often a broker says that it answers, and how long that stands.
	AnsweringInterval time.Duration
	AnsweringTtl      time.Duration
	// One answer's reads, and within them the wait for a network's verified state to load.
	AnswerTimeout     time.Duration
	StateWaitTimeout  time.Duration
	StatePollInterval time.Duration
	// The networks one broker answers at once, and those that wait. A question past them lapses, and the seller asks
	// again.
	WorkerCount   int
	QueueMaxCount int
	// The TEE models asked of their seller for one answer, the first that serves ending it.
	TeeModelMaxCount int
	// How long the read of what a seller's account holds serves every network.
	AccountMaxAge time.Duration
	// The log's one line for a service and a reason.
	LogInterval time.Duration
	// Whether an enclave may be given the network's mail: this build's EnclaveSettings.IndexerMail. Every Compute plan
	// promises a mail enclave all month, so while it is off none is sold (owner decision 1559).
	EnclaveMail bool
}

// The defaults.
func DefaultComputeSalesSettings() *ComputeSalesSettings {
	return &ComputeSalesSettings{
		PayMaxAge:         45 * time.Second,
		ShowMaxAge:        5 * time.Minute,
		RefreshAge:        10 * time.Second,
		ClockSkewMax:      10 * time.Second,
		WaitTimeout:       2 * time.Second,
		PollInterval:      100 * time.Millisecond,
		QuestionTtl:       2 * time.Second,
		AnsweringInterval: 10 * time.Second,
		AnsweringTtl:      30 * time.Second,
		AnswerTimeout:     8 * time.Second,
		StateWaitTimeout:  3 * time.Second,
		StatePollInterval: 100 * time.Millisecond,
		WorkerCount:       8,
		QueueMaxCount:     1024,
		TeeModelMaxCount:  5,
		AccountMaxAge:     10 * time.Second,
		LogInterval:       1 * time.Minute,
		EnclaveMail:       sidecar.DefaultEnclaveSettings().IndexerMail,
	}
}

// An error for settings that would let a payment open on an answer a minute old, or that answer nothing.
func (self *ComputeSalesSettings) Validate() error {
	if self.PayMaxAge <= 0 || time.Minute <= self.PayMaxAge+self.ClockSkewMax || self.ShowMaxAge < self.PayMaxAge {
		return fmt.Errorf("compute sales: a payment opens on an answer under a minute old, and a page on no newer one")
	}
	if self.RefreshAge <= 0 || self.PayMaxAge <= self.RefreshAge || self.ClockSkewMax < 0 {
		return fmt.Errorf("compute sales: an answer is asked for again before it lapses")
	}
	for _, positive := range []time.Duration{self.WaitTimeout, self.PollInterval, self.QuestionTtl, self.AnsweringInterval,
		self.AnswerTimeout, self.StateWaitTimeout, self.StatePollInterval, self.AccountMaxAge, self.LogInterval} {
		if positive <= 0 {
			return fmt.Errorf("compute sales: every time is positive")
		}
	}
	if self.AnsweringTtl <= self.AnsweringInterval {
		return fmt.Errorf("compute sales: a broker says again that it answers before its word lapses")
	}
	if self.WorkerCount <= 0 || self.QueueMaxCount <= 0 || self.TeeModelMaxCount <= 0 {
		return fmt.Errorf("compute sales: every count is positive")
	}
	return nil
}
