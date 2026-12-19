// One durable stop for all paid compute, including search (QD-1738, QD-1739).
// A set needs no key service. A clear needs two independent operators on the same incident.
package computeservice

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

// The broker and all operator commands use the same primary.
type ComputeChainStop struct {
	db       operator.Db
	settings *GammaTreasurySettings
}

// A missing store still supplies a reader. It always answers stopped.
func NewComputeChainStop(db operator.Db) *ComputeChainStop {
	return &ComputeChainStop{db: db, settings: DefaultGammaTreasurySettings()}
}

// Read the primary even when the previous answer was running.
func (self *ComputeChainStop) Standing(ctx context.Context) (bool, error) {
	if self == nil {
		return true, model.ErrComputeChainStopUnreadable
	}
	return model.ComputeChainStopStanding(ctx, self.db)
}

// The current stop and latest signer acknowledgment, including the first clear if any.
func (self *ComputeChainStop) Status(ctx context.Context) (*model.ComputeChainStopState, error) {
	return model.ComputeChainStopRow(ctx, self.db, nil)
}

// Set once. Concurrent operators and watchers keep the original stop, including a clear in progress.
func (self *ComputeChainStop) Set(ctx context.Context, by string, reason string) (*model.ComputeChainStopState, error) {
	if !model.ComputeTreasuryTextValid(by, self.settings.RecordTextMaxByteCount) || !model.ComputeTreasuryTextValid(reason, self.settings.RecordTextMaxByteCount) {
		return nil, errors.New("payment stop needs an operator and reason")
	}
	incident := sidecar.NewId().String()
	return model.ComputeChainStopRow(ctx, self.db, func(state *model.ComputeChainStopState, now time.Time) (bool, error) {
		if state.Revision%2 != 0 {
			return false, nil
		}
		*state = model.ComputeChainStopState{Revision: state.Revision + 1, IncidentId: incident, RecordedBy: by, Reason: reason, SetTime: &now, SignerRevision: state.SignerRevision}
		return true, nil
	})
}

// Acknowledgments name the revision the signer itself durably holds. An old answer can never satisfy a new stop.
func (self *ComputeChainStop) Acknowledge(ctx context.Context, revision int64) error {
	_, err := model.ComputeChainStopRow(ctx, self.db, func(state *model.ComputeChainStopState, now time.Time) (bool, error) {
		if revision < 0 || state.Revision < revision {
			return false, errors.New("unexpected signer revision")
		}
		if revision <= state.SignerRevision {
			return false, nil
		}
		// A matching reply in flight can become stale while the primary
		// advances. Leave the latest revision pending for a fresh delivery.
		if revision != state.Revision {
			return false, errors.New("signer acknowledgment is stale")
		}
		state.SignerRevision = revision
		return true, nil
	})
	return err
}

// Each environment's public operator roster. A key in either half may belong to only one operator.
type computeChainOperator struct {
	sshKey   ssh.PublicKey
	mldsaKey *mldsa.PublicKey
	digest   [sha256.Size]byte
}

// Parsed from compute_chain_stop.yml on each clear. No private keys are read by the operator command.
type ComputeChainOperators struct {
	window    time.Duration
	operators map[string]*computeChainOperator
}

// Public keys use ssh-keygen and ur-sign's single-line formats.
type computeChainOperatorLine struct {
	Rsa   string `yaml:"rsa"`
	Mldsa string `yaml:"mldsa"`
}

// Refuse unknown fields, duplicate identities, duplicate keys and keys weaker than the release pair.
func ParseComputeChainOperators(data []byte) (*ComputeChainOperators, error) {
	settings := DefaultGammaTreasurySettings()
	invalid := errors.New("invalid compute_chain_stop.yml operator roster or clear window")
	if settings.ConfigMaxByteCount < len(data) {
		return nil, invalid
	}
	config := struct {
		Window    time.Duration                       `yaml:"clear_window"`
		Operators map[string]computeChainOperatorLine `yaml:"operators"`
	}{Window: settings.ClearWindow}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if decoder.Decode(&config) != nil || decoder.Decode(new(any)) != io.EOF || config.Window <= 0 || len(config.Operators) < 2 {
		return nil, invalid
	}
	keys := &ComputeChainOperators{window: config.Window, operators: map[string]*computeChainOperator{}}
	seen := map[string]bool{}
	for by, line := range config.Operators {
		if !model.ComputeTreasuryTextValid(by, settings.RecordTextMaxByteCount) {
			return nil, invalid
		}
		key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line.Rsa))
		if err != nil || len(options) != 0 || len(rest) != 0 || key.Type() != ssh.KeyAlgoRSA || strings.ContainsAny(line.Rsa, "\r\n") {
			return nil, invalid
		}
		cryptoKey, ok := key.(ssh.CryptoPublicKey)
		if !ok {
			return nil, invalid
		}
		rsaKey, ok := cryptoKey.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rsaKey.N.BitLen() != 4096 {
			return nil, invalid
		}
		fields := strings.Split(line.Mldsa, " ")
		if (len(fields) != 2 && len(fields) != 3) || fields[0] != "ml-dsa-87" || strings.ContainsAny(line.Mldsa, "\r\n") {
			return nil, invalid
		}
		encoded, err := base64.StdEncoding.Strict().DecodeString(fields[1])
		if err != nil {
			return nil, invalid
		}
		mlKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), encoded)
		if err != nil || seen[string(encoded)] || seen[string(key.Marshal())] {
			return nil, invalid
		}
		seen[string(encoded)] = true
		seen[string(key.Marshal())] = true
		digest := sha256.Sum256(append(key.Marshal(), encoded...))
		keys.operators[by] = &computeChainOperator{sshKey: key, mldsaKey: mlKey, digest: digest}
	}
	return keys, nil
}

// The incident identifier and signing time are printed with the challenge. Neither signature is stored.
type ComputeChainClear struct {
	Env            string
	IncidentId     string
	By             string
	Signed         time.Time
	SshSignature   []byte
	MldsaSignature []byte
}

// The exact file signed by both ssh-keygen -Y sign -n ur-release and ur-sign sign.
func (self *ComputeChainClear) Message() []byte {
	return fmt.Appendf(nil, "urnetwork compute chains clear 1\nenv=%q\nincident=%q\nby=%q\nsigned=%s\n", self.Env, self.IncidentId, self.By, self.Signed.UTC().Format(time.RFC3339Nano))
}

// Verify both halves before taking a row lock. Recheck the incident and both times after every lock wait.
func (self *ComputeChainStop) Clear(ctx context.Context, keys *ComputeChainOperators, clear *ComputeChainClear) (*model.ComputeChainStopState, error) {
	limit := self.settings.ConfigMaxByteCount
	if keys == nil || clear == nil || keys.operators[clear.By] == nil || clear.Env == "" || clear.IncidentId == "" || len(clear.SshSignature) > limit || len(clear.MldsaSignature) > limit {
		return nil, errors.New("payment clear needs a configured operator and two signatures")
	}
	key := keys.operators[clear.By]
	if err := sidecar.VerifyComputeOperatorSignature(clear.Message(), clear.SshSignature, clear.MldsaSignature, key.sshKey, key.mldsaKey); err != nil {
		return nil, err
	}
	return model.ComputeChainStopRow(ctx, self.db, func(state *model.ComputeChainStopState, now time.Time) (bool, error) {
		return keys.approve(state, clear, now)
	})
}

// An expired approval, or one whose operator lost either key, cannot count toward a clear.
func (self *ComputeChainOperators) approve(state *model.ComputeChainStopState, clear *ComputeChainClear, now time.Time) (bool, error) {
	signed := clear.Signed.UTC()
	if state.Revision%2 == 0 || state.IncidentId != clear.IncidentId || state.SetTime == nil || signed.Before(*state.SetTime) || now.Before(signed) || now.Sub(signed) > self.window {
		return false, errors.New("clear does not name the current stop within its signing window")
	}
	key := self.operators[clear.By]
	first := self.operators[state.FirstBy]
	if first == nil || state.FirstTime == nil || now.Sub(*state.FirstTime) > self.window || !bytes.Equal(state.FirstKey, first.digest[:]) {
		state.FirstBy = clear.By
		state.FirstTime = &signed
		// Keep the key that signed this approval even if the roster changes.
		state.FirstKey = bytes.Clone(key.digest[:])
		return true, nil
	}
	if state.FirstBy == clear.By || first.digest == key.digest || now.Before(*state.FirstTime) {
		return false, errors.New("a second operator must sign this stop")
	}
	state.SecondBy = clear.By
	state.SecondTime = &signed
	state.Revision++
	return true, nil
}

// Resolve the primary on every admission, outside any ledger transaction. Refuse on a missing grant.
func (self *ComputeEngine) paymentStopped(ctx context.Context) (bool, error) {
	if test := self.deps.testPaymentStopped; test != nil {
		return test(ctx)
	}
	return computePaymentStop{env: self.Env()}.Standing(ctx)
}

// Each paid operation resolves the current primary grant. A broker
// cannot keep using an earlier connection after losing its grant.
type computePaymentStop struct {
	env operator.Env
}

// Keep environment lookup outside all ledger and lifecycle callbacks.
func (self computePaymentStop) Standing(ctx context.Context) (bool, error) {
	env := self.env
	if env == nil {
		return true, model.ErrComputeChainStopUnreadable
	}
	db, err := env.Db()
	if err != nil {
		return true, err
	}
	return NewComputeChainStop(db).Standing(ctx)
}

// A pause reveals no balances, prices or details of the operator incident.
func (self *ComputeEngine) paymentPause(ctx context.Context) *ComputeRefusal {
	if stopped, err := self.paymentStopped(ctx); stopped || err != nil {
		return &ComputeRefusal{Code: ComputeRefusalPaused, RetryAfter: self.settings.PausedRetryAfter}
	}
	return nil
}
