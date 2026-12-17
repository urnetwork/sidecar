# How does the load balancer get the new key exchange before sidecars require it? (needs the owner)

Track: sig-plan (sig-kem-lb)   Milestone: M2   Blocks: deploying step 7 (not building it); needs the owner
Ids: owner decision 821 answer 4; DESIGN §6.9, §19; D-PROTO-29; warp/lb/Dockerfile, warp/warpctl/config.go:853

**Context.** Step 7 makes our own devices and edges refuse any key exchange but X25519MLKEM768. The nginx load balancer can't offer it: its image is built on Ubuntu 24.04, and its group list is `X25519:prime256v1:secp384r1`. From memory, Ubuntu 24.04 has OpenSSL 3.0 and the new group needs 3.5; both must be checked live. The Go front (server/nginx) already offers the new group. The design says nothing about how the lb gets it. If sidecars ship first, none of them can reach our services.

**Options.**
1. Move the lb image to a base with OpenSSL 3.5, list the new group first, and deploy it to every lb host before the first sidecar that requires it. The old groups stay for older apps. Cost: a new base image in production, which the owner builds and deploys.
2. Keep the base and build OpenSSL 3.5 into the nginx build. Cost: a pinned source to keep patched.
3. Serve the sidecar hosts only through the Go front. Cost: a bigger routing change.

**Recommendation.** Option 1. Build no switch that turns the rule off: that would weaken answer 4.
