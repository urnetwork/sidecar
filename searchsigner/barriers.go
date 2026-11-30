// Every barrier searchsigner calls (§22.4, §22.8): the names a fault schedule holds, listed once here so a schedule
// and the code agree. A name is searchsigner.<part>.<point>, with .before and .after around a linearization point. A
// key is opaque: a nonce's barrier key (searchSignerBarrierKey), a block's number in decimal, a ticket's barrier key,
// the jobs' lock's name, a try of it's outcome or a job's name, never a nonce, a payee or a ticket itself (I-13).
//
// Each hook may block for as long as a schedule holds it, so none is called with a state lock held.

package searchsigner

// The signer's steps (SRCH-M13-03, SRCH-M13-04).
const (
	// Around an issue's transaction, whose commit is the nonce's issue: a retry held at .before finds no row, and one
	// past .after finds the row and its claim.
	BarrierSearchSignerIssueBefore = "searchsigner.sign.issue.before"
	BarrierSearchSignerIssueAfter  = "searchsigner.sign.issue.after"
	// Around one finalized block's application, whose commit moves the cursor (settle.go), keyed by the block's number.
	BarrierSearchSignerBlockBefore = "searchsigner.settle.block.before"
	BarrierSearchSignerBlockAfter  = "searchsigner.settle.block.after"
	// Around an answer's transaction, whose commit counts the authorization into its day (reports.go).
	BarrierSearchSignerAnswerBefore = "searchsigner.report.answer.before"
	BarrierSearchSignerAnswerAfter  = "searchsigner.report.answer.after"
)

// The engine's jobs' runner (engine_jobs.go; CSRV-M13-01).
const (
	// After each try of the Postgres jobs' lock, keyed by its outcome, taken or held (by another host).
	BarrierSearchSignerJobLockTried = "searchsigner.jobs.lock.tried"
	// Around taking the lead, once the jobs' lock is held, keyed by the lock's name: a pass begins only after .after.
	BarrierSearchSignerJobLeadBefore = "searchsigner.jobs.lead.before"
	BarrierSearchSignerJobLeadAfter  = "searchsigner.jobs.lead.after"
	// A lead's end, once its passes have ended and before the lock is released, keyed by the lock's name.
	BarrierSearchSignerJobLeadEnd = "searchsigner.jobs.lead.end"
	// Around one pass, keyed by the job's name.
	BarrierSearchSignerJobPassBefore = "searchsigner.jobs.pass.before"
	BarrierSearchSignerJobPassAfter  = "searchsigner.jobs.pass.after"
)
