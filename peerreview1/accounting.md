# Usage, spend policy and inline credit

The checks below follow a request across the API handler, the server's controller and model, the Sidecar ledger, and the usage readers. The owner decisions in DESIGN-MCP §§51.5, 51.8 and 51.12 distinguish a payment cap, a day or month budget, a network load limit and prepaid credit. Satisfying one does not establish the others. The seller, client and ledger each have a role.

<a id="r01"></a>

## R01 · High · Shared budgets are checked before payment but committed afterwards

**Required invariant.** AGENT-2, D-AG-3 and §51.8 require purchases to fit the applicable spend caps when admitted. The grant must still honor settled credit exactly once.

* `server/api/api.go:414–415` and `server/controller/x402_controller.go:2486–2543` distinguish agent-key purchases from device top-ups. The latter have a claim and a void path in `server/controller/x402_compute.go:401–430`. That claim is specific to the device purchase.
* The agent path at `x402_controller.go:1265–1297` checks, verifies and settles before it grants. At `server/controller/x402_agent_skus.go:362–410`, the key and network decisions read already committed usage, daily load and ledger limits. The aggregate in `server/model/agent_key_model.go:735–813` sums posted purchases and charges. There is no corresponding pending amount in this admission path.
* The grant transaction at `x402_agent_skus.go:291–325` serializes **grants** and handles duplicate settlement IDs. It is too late to decide how much money two different jobs together may spend. `sidecar/controller/compute_lot.go:119–155,192` preserves already paid credit and marks a limit breach for review.

**Local result.** The controller and database confirmed the discrepancy in all five iterations of a test-only assertion. The daily allowance was $5. Each iteration recorded two local confirmations and **$10 of posted purchases**, then correctly refused a later request. The expected total was at most $5. This used a temporary database, an isolated network and a simulated facilitator. No funds moved. The existing `TestX402AgentSkusOnTheDatabase` and `TestX402ComputeCreditOfferFor` passed in the same run. This result measures the per-key daily cap. The monthly and shared network cases still need independent execution.

**Impact.** Jobs sharing an allowance can each be priced within the limit while their combined total exceeds it. A correct sequential refusal and idempotent handling of one settlement are both necessary but insufficient. Apply the same reasoning to the shared network load. Evidence for the network case is source inspection.

**Fix and test.** Reserve the amount atomically across affected day, month and network buckets before external settlement. Commit once by stable purchase ID, release on definitive failure, and reconcile an uncertain result. Keep network calls outside database locks. Use the repository's simulated facilitator with two approved jobs that together exceed the allowance. Assert at most one confirmation and an exact posted amount. Repeat across a month boundary, two keys sharing a network, duplicate callbacks, cancellation and a lost reply.

<a id="r02"></a>

## R02 · High · The usage rows miss work that should count toward spend

DESIGN-MCP §51.12 and AGENT-20 require per-key counts for enclave time, model calls and charges, searches, bytes and purchases. `server/agent_accounts_schema.go:77–92` and `server/model/agent_usage_model.go:7–19,59–151` define the right counters. The production writers I found are the client byte drain at `server/model/network_client_data_cap_model.go:1125` and the purchase grant at `server/model/x402_purchase_model.go:72`.

I traced references to the usage table, its additive update, the exported `AddApiKeyUsage` and the spend check. I found no production compute or enclave writer for the other counters in the reviewed trees. The SDK and MCP readers at `sdk/api_agent_key_calls.go:169–203` and `server/mcp/usage.go:238–259` can return a partial day. The next spend decision in R01 reads that same partial total. This concerns attribution to a key. It does not imply the network ledger failed to bill the work.

`server/mcp/usage_test.go:101–104` and `server/model/agent_key_model_db_test.go:108` fill counters directly. Route two keys through actual work admission with local fake providers. Persist a counts-only event tied to a durable work ID and the initiating key. Deduplicate it before applying the additive update, reserve estimated spend, and settle to actual spend. Verify per-key and owner reads, a retry, the next budget decision, deletion and retention. Keep prompts, destinations, queries and addresses out of the event.

<a id="r03"></a>

## R03 · High · Inline credit offers stop at the helper boundary

AGENT-5 and D-AG-10 require ordinary eligible calls refused for insufficient credit to receive an actionable HTTP 402, then run after a paid retry. §51.25 separately suppresses offers to listing-safe clients.

`sidecar/controller/compute_x402.go:150–194` computes the shortfall and `server/controller/x402_agent_skus.go:448–506` prices and writes the offer. I could not trace a production caller of `ComputeX402OfferFor`, `X402ComputeCreditOfferFor` or `WriteX402ComputeCreditRequired` from either the hosted or enclave request paths. `server/controller/x402_compute_credit_ledger.go` describes the connection in a comment. The data-pack path for fetch (`server/mcp/server.go:51`), Team month for enclave creation (`server/mcp/enclave_tools.go:319–330`) and standalone purchase routes each solve a different case.

Drive the real HTTP entry points with fake balances and settlement. Verify sufficient credit runs immediately, eligible shortfalls produce the minimum offer bound to that work, and a retry rechecks admission and executes once. Include payment-cap refusal, repeated settlement, a paused sale with no terms, and no offer for a listing-safe client.

**Correct the example.** DESIGN-MCP line 1497 asks for two $5 steps with $7 needed and $2 left. Line 333 says to buy the minimum that covers the shortfall. One step is sufficient, as `sidecar/controller/compute_x402_test.go:34–39` expects. Use $7.01 needed for the two-step example. `server/controller/x402_agent_skus_test.go:164–201` passes $7 **short** to a helper, which is a different input.

<a id="r20"></a>

## R20 · Low · The 400-day read limit admits 401 UTC dates

`server/model/agent_usage_model.go:36,180–185,222–246,295,337` specifies a 400-day maximum, compares the difference between dates with 400 and includes both endpoints. Dates 400 days apart name 401 days. This affects the request envelope. The retention job can still leave fewer rows to return.

Count the inclusive days or compare against `from.AddDate(0, 0, limit-1)`. Cover a single date, 400, 401 and 402 dates, a leap day and a reversed range. Pick one documented default too. The model and `sdk/api_agent_key_calls.go:119` specify 30 days before today through today, which covers 31 dates. The public method at line 172 says the last 30 days. The existing `server/model/agent_key_model_test.go:96–110` asserts the former.

**Reproduced.** I compiled the server's model tests with [one extra test](cases/review_usage_test.go.txt) mapped to `server/model/review_usage_test.go`. It fixes the end date at 2026-12-31. The production parser accepted 1, 400 and 401 date labels and refused 402. Only the 401 assertion failed. Both existing tests in the same run, `TestApiKeyUsageRange` and `TestAgentKeysOnTheDatabase`, passed. The boundary check calls the range function directly. It makes no assumption about how much historical usage the database retains.
