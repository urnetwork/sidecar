# How soon after a downgrade does the hosted store turn read-only, and what do the grace columns hold before the market gives a reason?

**Answer (owner, 2026-12-01; ledger QD-1549).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: A 60-second detector inside the spent pass writes provisional columns (a kind not yet known, the end at NDT + 90 days, read as a lapse); the hourly pass sets the kind once within a day and moves the end to NDT + 30 days if it is chosen (no warning is due before day 23) Why: With D-QUOTA-18 open, every kind reads as a lapse meanwhile (STORAGE-814.md section 9).
Track: storage-tiers-server, storage-grace-pass   Milestone: M2   Blocks: the read-only list's start
Ids: §20.7's downgrade row ("within NetworkTierOf's cache"), §19.4 and D-OPS-23 (an hourly pass writes the columns), §20.14 ("written at the grace's start"), D-QUOTA-18

**Context.**
- The over-limit list reads the grace columns, which an hourly pass writes; the kind, which decides the end, may take
  a day to read from the market.

**Options.**
1. A 60-second detector inside the spent pass writes provisional columns (a kind not yet known, the end at NDT + 90
   days, read as a lapse); the hourly pass sets the kind once within a day and moves the end to NDT + 30 days if it is
   chosen (no warning is due before day 23) — D-OPS-23's "hourly" holds for everything but detection
2. Accept up to an hour's lag, writes in it moving with the wizard — an hour of writes after a downgrade
3. Join head rows and balances on every 5-second over-limit read — a scan that grows with hosted networks

**Recommendation.** Option 1. With D-QUOTA-18 open, every kind reads as a lapse meanwhile (STORAGE-814.md section 9).
