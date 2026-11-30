// The compute terms' web search clause (DESIGN-COMPUTE §14.3, §21.9, §21.11; BAL-M13-03): a network's searches run
// under it, which it accepts when it turns search on, by an Owner or Admin after the clause's text was shown to them,
// in the apps' compute settings (Compute().AcceptTerms) or by `ur compute terms accept` on /dev/tty, through
// POST api/compute/terms; api keeps it in compute_terms, the broker's projection carries it, and the broker admits no
// search for a network without it, answering search_off naming the fix:
//
//	ComputeTermsOf               GET api/compute/terms' answer: the compute terms' version, the web search clause as
//	                             this build publishes it, and every clause the network accepted, by whom and when
//	ComputeAcceptSearchClause    POST api/compute/terms' act: the web search clause at the version the person was
//	                             shown, refused where it is not the one published now or none is, committed to
//	                             compute_terms, then written into the projection under the network's fence
//	ComputeSearchClauseAccepted  the broker's read at admission (SRCH's ComputeSearchLedger.ClauseAccepted): the
//	                             projection's flag, or compute_terms where the projection is absent or marked
//
// The flag's write, after the row's commit, takes the network's fence that every booking, drop and rebuild takes, so a
// rebuild racing it reads the committed row or runs after the write: either way the projection ends with it. Where
// Redis cannot take the write, the projection is marked for a rebuild, best effort, and the act answers
// ErrComputeTermsUnprojected so its caller retries; the row stands meanwhile, and a retry writes the flag again.
//
// No agent, MCP tool or run accepts: the route takes only an Owner's or Admin's untagged device or the network's own
// credential (handler's frame), the CLI's daemon method is a Confirm method refused under a harness, and the sdk's
// AcceptTerms is the app's UI's. Each function takes the Env first (owner decision 594). Safe for concurrent use.

package controller

import (
	"context"
	"errors"
	"fmt"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

var (
	// No web search clause is published in this build: nothing to accept (§21.11's G-SRCH-parallel).
	ErrComputeTermsUnpublished = errors.New("compute terms: the web search clause is not published")
	// The version accepted is not the one published now: the person was shown another text, and accepts again.
	ErrComputeTermsChanged = errors.New("compute terms: the web search clause changed since it was shown")
	// The acceptance committed, and the projection could not take it: the caller retries, which writes it again.
	ErrComputeTermsUnprojected = errors.New("compute terms: the acceptance did not reach the broker's projection")
)

// A network's compute terms as GET api/compute/terms answers them.
type ComputeTermsView struct {
	// The compute terms' version a checkout shows now (model.ComputeTermsVersion).
	TermsVersion int64
	// The web search clause as this build publishes it, nil for none.
	WebSearchClause *model.ComputeTermsClauseText
	// Every clause the network accepted, by clause, with its version, its accepting user and its time.
	Accepted []*model.ComputeTerms
}

// The network's acceptance of clause in the view, nil for none.
func (self *ComputeTermsView) AcceptedClause(clause string) *model.ComputeTerms {
	for _, terms := range self.Accepted {
		if terms.Clause == clause {
			return terms
		}
	}
	return nil
}

// networkId's compute terms, with the web search clause published (see the file header).
func ComputeTermsOf(env operator.Env, ctx context.Context, networkId operator.Id, published *model.ComputeTermsClauseText) (*ComputeTermsView, error) {
	if networkId == (operator.Id{}) {
		return nil, fmt.Errorf("%w: the terms of a network", ErrComputeLedgerArgs)
	}
	accepted, err := model.ComputeTermsOfNetwork(env, ctx, networkId)
	if err != nil {
		return nil, err
	}
	return &ComputeTermsView{TermsVersion: model.ComputeTermsVersion, WebSearchClause: published, Accepted: accepted}, nil
}

// One acceptance of the web search clause.
type ComputeSearchClauseAcceptRequest struct {
	NetworkId operator.Id
	// The accepting user: the Owner's or Admin's member behind the device or the network's credential.
	UserId operator.Id
	// The version the person was shown, which must be the one published now.
	Version int64
}

// Accepts the web search clause for request's network (see the file header): refused with ErrComputeTermsUnpublished
// where published is nil, and ErrComputeTermsChanged where request names another version, both before any store is
// asked; then compute_terms and the projection. The network's acceptance as it stands after, a repeat answering the
// first acceptance at that version.
func ComputeAcceptSearchClause(env operator.Env, ctx context.Context, settings *model.ComputeLedgerSettings, published *model.ComputeTermsClauseText, request *ComputeSearchClauseAcceptRequest) (*model.ComputeTerms, error) {
	if published == nil || published.Clause != model.ComputeTermsClauseWebSearch || published.Version <= 0 {
		return nil, ErrComputeTermsUnpublished
	}
	if request.Version != published.Version {
		return nil, ErrComputeTermsChanged
	}
	var zero operator.Id
	if request.NetworkId == zero || request.UserId == zero {
		return nil, fmt.Errorf("%w: an acceptance names its network and its user", ErrComputeLedgerArgs)
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		_, err := model.ComputeSearchClauseAcceptInTx(env, ctx, tx, request.NetworkId, request.Version, request.UserId, clock.Now())
		return err
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	var accepted *model.ComputeTerms
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		accepted = nil
		if err := model.ComputeFenceInTx(env, ctx, tx, request.NetworkId); err != nil {
			return err
		}
		var err error
		accepted, err = model.ComputeSearchClauseOfInTx(env, ctx, tx, request.NetworkId)
		if err != nil {
			return err
		}
		if accepted == nil {
			return fmt.Errorf("compute terms: the acceptance committed did not read")
		}
		testHookBarrier("compute_terms.projection.before", request.NetworkId.String())
		if _, err := model.ComputeProjectionSearchClauseSet(env, ctx, request.NetworkId, accepted.TermsVersion); err != nil {
			return fmt.Errorf("%w: %w", ErrComputeTermsUnprojected, err)
		}
		testHookBarrier("compute_terms.projection.after", request.NetworkId.String())
		return nil
	}, operator.DbIsolationReadCommitted)
	if errors.Is(err, ErrComputeTermsUnprojected) {
		// a projection that may hold no acceptance admits nothing until a rebuild writes it from compute_terms
		model.ComputeProjectionMarkRebuild(env, ctx, request.NetworkId)
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	return accepted, nil
}

// Whether networkId accepted the compute terms' web search clause, at any version, as the broker reads it at a
// search's admission: the projection's flag where the projection is present with no rebuild due, else compute_terms,
// which the projection is rebuilt from. An error means neither answered, and the search is refused.
func ComputeSearchClauseAccepted(env operator.Env, ctx context.Context, networkId operator.Id) (bool, error) {
	clause, err := model.ComputeProjectionSearchClauseRead(env, ctx, networkId)
	if err != nil {
		return false, err
	}
	if clause.Readable {
		return 0 < clause.Version, nil
	}
	db, err := env.Db()
	if err != nil {
		return false, err
	}
	accepted := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		terms, err := model.ComputeSearchClauseOfInTx(env, ctx, tx, networkId)
		if err != nil {
			return err
		}
		accepted = terms != nil && 0 < terms.TermsVersion
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadOnly)
	return accepted, err
}
