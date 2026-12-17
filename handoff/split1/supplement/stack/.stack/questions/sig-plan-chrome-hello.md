# May a sidecar's platform connections stop looking like Chrome, so they can refuse the old key exchange? (needs the owner)

Track: sig-plan (sig-kem-clients)   Milestone: M2   Blocks: the platform-transport part of sig-kem-clients; needs the owner
Ids: owner decision 821 answer 4; DESIGN §6.9 (the platform's transports are named); connect/net_tls_hello.go

**Context.** Connect sends Chrome's TLS greeting on its platform connections, so a censor sees a browser. Chrome's greeting also offers the old groups. The design says a sidecar offers X25519MLKEM768 alone on the platform's transports. Connect allows that today through its TLS settings, but `chromeClientHelloApplies` then drops Chrome's greeting (it returns false when CurvePreferences is set). A greeting that offers one group is easy to spot and block. Neither the design nor the handoff mentions this.

**Options.**
1. Keep Chrome's greeting on platform connections, and close the connection after the handshake if the agreed group is not X25519MLKEM768. Nothing is sent on a weaker connection. Cost: the greeting offers old groups, so the words "offers ... alone" in §6.9 change for this path.
2. Offer only the new group, as §6.9 says. Cost: sidecars lose the Chrome disguise.
3. Option 2 everywhere but where a device is set to hide its traffic. Cost: two paths.

**Recommendation.** Option 1. No data crosses a weaker key exchange, and the disguise stays. Option 1 may need a small connect change beyond C24 and C25; pushing connect needs the owner.
