//go:build !ios_extension && !sidecar_http

package tuning

// wire.go -- what the daemon's tuning methods take and answer. An app that asks another program's daemon has these and
// not the methods, which daemon.go keeps for a computer.

import "github.com/urnetwork/sidecar"

// The daemon's tuning methods. Starting, going on, using, going back, sending and forgetting are a person's acts: they
// need a confirmed call from a control session with no harness process above it.
const (
	MethodModels   = "tune.models"
	MethodEstimate = "tune.estimate"
	MethodStart    = "tune.start"
	MethodStatus   = "tune.status"
	MethodStop     = "tune.stop"
	MethodGo       = "tune.go"
	MethodUse      = "tune.use"
	MethodBack     = "tune.back"
	MethodFile     = "tune.file"
	MethodSend     = "tune.send"
	MethodForget   = "tune.forget"
)

// Why a model can't be tuned (ModelView.WhyId).
const (
	// It runs in its own program, which our settings don't reach.
	WhyProgram = "program"
	WhyTools   = "tools"
	// Calls are charged, and nobody knows at what price.
	WhyPrice = "price"
	// The catalog gives no run to it now. Why has its reason.
	WhyUnavailable = "unavailable"
)

// Every method's params. Each method reads its own.
type Params struct {
	Network string `json:"network,omitempty"`
	// The model without its effort: estimate, start and back.
	Model string `json:"model,omitempty"`
	// The tuning: every method after start. status without one lists all.
	Id string `json:"id,omitempty"`
	// start needs one, and go takes a new one.
	Limit *Limit `json:"limit,omitempty"`
	// status: answers once the revision differs from this one.
	After *uint64 `json:"after,omitempty"`
	// file and send: a model's name that isn't in our list goes along. The person saw it by itself and agreed.
	WithName bool `json:"with_name,omitempty"`
	// send: the words beside the file, the file's SHA-256 as it was shown, and the person's word that a text which
	// looks like a secret is none.
	Text            string `json:"text,omitempty"`
	Sha256          string `json:"sha256,omitempty"`
	SecretConfirmed bool   `json:"secret_confirmed,omitempty"`
}

// One model as tune.models lists it.
type ModelView struct {
	Model    string `json:"model"`
	Provider string `json:"provider"`
	// balance, plan, key or computer: what pays.
	Pays string `json:"pays"`
	// The plan's name, where one pays.
	Plan string `json:"plan,omitempty"`
	// Why it can't be tuned here, empty where it can: one of the Why ids, for an app's own words, and ours.
	WhyId string `json:"why_id,omitempty"`
	Why   string `json:"why,omitempty"`
	// The person's settings in use for it.
	Tuned *sidecar.HarnessTunedView `json:"tuned,omitempty"`
}

// tune.estimate's answer.
type EstimateView struct {
	Subject  *Subject  `json:"subject"`
	Estimate *Estimate `json:"estimate"`
}

// tune.status's answer.
type StatusView struct {
	Revision uint64  `json:"revision"`
	Tunings  []*View `json:"tunings"`
	// Each tuning's result in words, by its id.
	Summaries map[string]string `json:"summaries,omitempty"`
}

// tune.file's answer: everything that is sent.
type FileView struct {
	Name    string `json:"name"`
	Text    string `json:"text"`
	Sha256  string `json:"sha256"`
	Summary string `json:"summary"`
	// The model's name where it isn't in our list and may be the person's own word. A surface shows it by itself and
	// asks. It is in text only where with_name asked for it. Neither is given to an agent.
	OwnName string `json:"own_name,omitempty"`
}

// The words that go beside the file where the person writes none.
func (self *FileView) Message() string {
	return "Tuning result. " + self.Summary
}
