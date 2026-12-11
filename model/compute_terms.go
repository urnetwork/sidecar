// The compute terms' web search clause in the ledger's stores (DESIGN-COMPUTE §14.3, §14.4, §21.9, §21.11, compute-2;
// BAL-M13-03): compute_terms keeps one row a clause a network accepted, its version, the accepting user and the time
// (the table's §14.6 row is compute-2's, by compute-plan-money-schema-gaps, QD-1252), and the network's projection
// carries the web search clause's acceptance, which the broker admits a search under:
//
//	ComputeTermsClauseWebSearch          the clause's name beside BAL-M12-08's compute
//	ComputeTermsWebSearchClause          the clause as this build publishes it: none yet
//	ComputeTermsOfNetwork                every clause a network accepted, by whom and when
//	ComputeProjectionSearchClauseSet     search_clause, the version accepted, into {cmp_<network_id>}
//	ComputeProjectionSearchClauseRead    the flag as admission reads it, with whether the projection may be read
//
// A rebuild (ComputeProjectionRebuild) writes the flag from compute_terms with the rest of the projection, read under
// the network's fence, so a lost cache loses no acceptance; a projection absent or marked is read past, to
// compute_terms (controller's ComputeSearchClauseAccepted).
//
// Each function takes the Env first (owner decision 594).

package model

import (
	"context"
	"fmt"
	"strconv"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The clause compute_terms keeps the web search clause under (§21.9, §21.11): an identifier.
const ComputeTermsClauseWebSearch = "web_search"

// One clause of the compute terms as URnetwork publishes it: its name, its version, an identifier raised with each
// revision of its text, and its text, which the apps' compute settings and `ur compute terms accept` show whole before
// an Owner or Admin accepts it.
type ComputeTermsClauseText struct {
	Clause  string
	Version int64
	Text    string
}

// The web search clause as this build publishes it: none, since its text is counsel's to draft, carrying Parallel's
// Customer Terms and AUP and forbidding an authorization's use outside URnetwork's tools, before any user's search
// (§21.11's G-SRCH-parallel). Until a build carries it, no network can accept it, so the broker admits no search and
// the tool answers search_off naming the fix.
func ComputeTermsWebSearchClause() *ComputeTermsClauseText {
	return nil
}

// Every clause networkId accepted, by clause, each with its version, its accepting user and its time; none for a network
// that accepted none.
func ComputeTermsOfNetwork(env operator.Env, ctx context.Context, networkId operator.Id) ([]*ComputeTerms, error) {
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	termsList := []*ComputeTerms{}
	err = db.Db(ctx, func(conn operator.DbConn) error {
		termsList = []*ComputeTerms{}
		rows, err := conn.Query(ctx, `
			SELECT clause, terms_version, user_id, accept_time FROM compute_terms WHERE network_id = $1 ORDER BY clause
		`, networkId)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			terms := &ComputeTerms{NetworkId: networkId}
			if err := rows.Scan(&terms.Clause, &terms.TermsVersion, &terms.UserId, &terms.AcceptTime); err != nil {
				return err
			}
			terms.AcceptTime = terms.AcceptTime.UTC()
			termsList = append(termsList, terms)
		}
		return rows.Err()
	})
	return termsList, err
}

// What the clause's write answered where a projection took it.
const computeScriptSet ComputeScriptOutcome = "set"

var (
	// The web search clause's acceptance into the projection (§21.9): search_clause, the version accepted, raised and
	// never lowered, so a late write of an older acceptance changes nothing. An absent projection takes nothing, its
	// rebuild reading compute_terms; a marked one takes it, and the rebuild that clears the mark reads compute_terms
	// again under the network's fence.
	//
	// KEYS: the projection. ARGV: the version accepted.
	// Reply: {outcome}: set (a repeat too, and a version the field held already), absent (no projection).
	computeProjectionSearchClauseScript = &operator.RedisScript{
		Name: "compute-projection-search-clause",
		Source: computeHoldPrelude + `
if not cmp_present() then
	cmp_invalidate_rebuild()
	return {'absent'}
end
local version = cmp_int(ARGV[1], 'the clause version')
if cmp_get(1, 'search_clause') < version then
	cmp_invalidate_rebuild()
	redis.call('HSET', KEYS[1], 'search_clause', cmp_str(version))
end
return {'set'}
`,
	}

	// The flag as admission reads it.
	//
	// KEYS: the projection. Reply: {version, rebuild, search_clause}, "" for a field it lacks.
	computeProjectionSearchClauseReadScript = &operator.RedisScript{
		Name: "compute-projection-search-clause-read",
		Source: `
return redis.call('HMGET', KEYS[1], 'version', 'rebuild', 'search_clause')
`,
	}
)

// Writes version, the web search clause's version networkId accepted, into its projection, after compute_terms
// committed it (see the file header): whether a projection took it, false for none, which its rebuild writes.
func ComputeProjectionSearchClauseSet(env operator.Env, ctx context.Context, networkId operator.Id, version int64) (bool, error) {
	if version <= 0 {
		return false, fmt.Errorf("%w: an accepted clause's version is positive", ErrComputeProjectionArgs)
	}
	if err := computeProjectionAmount("the clause version", version); err != nil {
		return false, err
	}
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return false, err
	}
	reply, err := redis.RunScript(ctx, computeProjectionSearchClauseScript, []string{ComputeProjectionKey(networkId)}, []string{strconv.FormatInt(version, 10)})
	if err != nil {
		return false, err
	}
	outcome, err := computeScriptOutcome(reply, computeScriptSet, ComputeScriptAbsent)
	if err != nil {
		return false, err
	}
	return outcome == computeScriptSet, nil
}

// The projection's word on the web search clause.
type ComputeProjectionSearchClause struct {
	// The projection may be read: present, with no rebuild due. Otherwise its word is none, and compute_terms is read.
	Readable bool
	// The version the network accepted, zero for none.
	Version int64
}

// networkId's web search clause as its projection carries it.
func ComputeProjectionSearchClauseRead(env operator.Env, ctx context.Context, networkId operator.Id) (*ComputeProjectionSearchClause, error) {
	redis, err := computeProjectionRedis(env)
	if err != nil {
		return nil, err
	}
	reply, err := redis.RunScript(ctx, computeProjectionSearchClauseReadScript, []string{ComputeProjectionKey(networkId)}, nil)
	if err != nil {
		return nil, err
	}
	values, err := computeReplyStrings(reply)
	if err != nil {
		return nil, err
	}
	if len(values) != 3 {
		return nil, fmt.Errorf("%w: the clause's read answers 3 values", ErrComputeProjectionReply)
	}
	clause := &ComputeProjectionSearchClause{Readable: values[0] != "" && values[1] == ""}
	if values[2] != "" {
		version, err := strconv.ParseInt(values[2], 10, 64)
		if err != nil || version < 0 {
			return nil, fmt.Errorf("%w: the clause version %q", ErrComputeProjectionReply, values[2])
		}
		clause.Version = version
	}
	return clause, nil
}

// networkId's acceptance of the web search clause in tx, nil where it accepted none: what a rebuild writes into the
// projection, read under the network's fence.
func ComputeSearchClauseOfInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) (*ComputeTerms, error) {
	return ComputeTermsOfInTx(env, ctx, tx, networkId, ComputeTermsClauseWebSearch)
}

// Records in tx that networkId accepted the web search clause at version, by userId at acceptTime, unless it accepted
// that version or a newer one before: whether this call wrote a row.
func ComputeSearchClauseAcceptInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id, version int64, userId operator.Id, acceptTime time.Time) (bool, error) {
	return ComputeTermsAcceptInTx(env, ctx, tx, &ComputeTerms{
		NetworkId: networkId, Clause: ComputeTermsClauseWebSearch, TermsVersion: version, UserId: userId, AcceptTime: acceptTime,
	})
}
