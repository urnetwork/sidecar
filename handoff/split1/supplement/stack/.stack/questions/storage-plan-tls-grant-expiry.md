# Where does a Community tls/ registration state "the expiry the registration states", which D-TLS-16's time box reads?

**Answer (owner, 2026-12-01; ledger QD-1576).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `SocketRegistration.grant_expire_millis`, capped by the service at 7 days (24 h on probation) and carried as the ticket's `grant_expire_time_millis`, with a sock-1 row through design-records
Track: storage-community-tls   Milestone: M5   Blocks: Community's tls/ time box
Ids: D-TLS-16, §13.9's Community row, §9.5's SocketRegistration, §2.8 sock-1

**Context.**
- With no publish grant on Community, the time box reads the registration's stated expiry, but §9.5's registration and
  sock-1 carry no expiry field.

**Options.**
1. `SocketRegistration.grant_expire_millis`, capped by the service at 7 days (24 h on probation) and carried as the
   ticket's `grant_expire_time_millis`, with a sock-1 row through design-records — one field and its row
2. No time box on Community — drops D-TLS-16's bound
3. A fixed 7-day box from the first registration — ignores a shorter stated expiry

**Recommendation.** Option 1.
