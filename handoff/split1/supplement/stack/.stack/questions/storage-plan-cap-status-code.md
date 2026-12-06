# Does a local store's cap refuse with 429 RESOURCE_EXHAUSTED or with 403 QUOTA_LIMIT?

**Answer (owner, 2026-12-01; ledger QD-1534).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: 403 QUOTA_LIMIT with limit_key `store_cap` or `store_disk` and upgrade false, the design's text fixed through design-records
Track: storage-caps, storage-host   Milestone: M2   Blocks: the cap's refusal
Ids: D-EVS-75, §11.13.1's refusal row, §11.20's upload text, §20.7, §11.6's codes row, FS-131, FS-113, protocol/EVS-FORMAT.md, evsservice/refusal_codes.go:230

**Context.**
- §11.13.1's refusal row and D-EVS-75 have the cap answer a QuotaRefusal as RESOURCE_EXHAUSTED, a 429 with no
  Retry-After.
- §11.6's codes row says QUOTA_LIMIT is 403 and never 429, "since a 429 refuses nothing"; EVS-FORMAT.md and the code
  agree, and clients retry a 429.
- FS-131 wants the refusals "recorded as FS-113's refusals are", which only QUOTA_LIMIT is.

**Options.**
1. 403 QUOTA_LIMIT with limit_key `store_cap` or `store_disk` and upgrade false, the design's text fixed through
   design-records — one row's wording
2. 429 RESOURCE_EXHAUSTED as §11.13.1 writes — clients retry a refusal no wait lifts, and FS-131's record clause fails
3. A new code — one more code every client must know

**Recommendation.** Option 1.
