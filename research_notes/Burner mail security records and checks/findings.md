# Burner mail security records and checks: SPF, DKIM, DMARC, MTA-STS, TLS-RPT and DANE, a regular check, and tap to fix

Research for the design of burner mail's email-security records. The owner asked that burner domains have their DMARC, DKIM, SPF and other email-security records set correctly; that a regular check confirm them; and that a prompt in the burner settings offer "tap to fix" when they aren't. Burner domains are either names in a zone URnetwork hosts and signs, or a Team's custom domain whose DNS may be hosted elsewhere. Burners receive mail and can reply. Researched 2026-12-08.

Sources: every RFC was read in its rfc-editor.org text; mailbox providers' rules were read on their own pages; 23 papers were read in their PDFs, each with a note in `factury/research/papers/` (file names given as "note …"). Quotes and links are in the evidence files beside this one: `evidence-standards.md` (question 1), `evidence-providers.md` (2), `evidence-fixing.md` (5), and the papers' quotes in `evidence-papers-spoofing.md`, `evidence-papers-dkim-dmarc-dns.md` and `evidence-papers-tls.md`. Vendor claims are marked as such.

## 1. The records and their correct values

### Takeaway
DMARC became a Proposed Standard in May 2026 (RFC 9989 to RFC 9991), with a DNS tree walk in place of the Public Suffix List, new `psd=` and `np=` tags, and `t=` in place of `pct`. The rest is settled.
- SPF: one record per name, at most 10 querying terms and 2 void lookups; `~all` where a name sends, `-all` where it never does.
- DKIM: RSA-2048 with rotation and explicit revocation.
- DMARC: `reject` where all mail is known.
- Inbound TLS: MTA-STS and TLS-RPT for senders that use the web PKI, DANE for those that validate DNSSEC.
- Null MX for names that take no mail.

What changes for burners is mostly coverage: wildcard twins for SPF, HELO records, `psd=n`, report authorization, and making the operator's DNS answers small enough.

### Cited Findings
- **RFC 9989** obsoletes RFC 7489 and RFC 9091. Its tree walk stops at a record with `psd=n` ("this is the Organizational Domain") and treats a `psd=y` record as a public suffix. `np` sets the policy for names that return NXDOMAIN. `pct` was dropped because it "was usually not accurately applied, unless the value specified was either 0 or 100". DMARC's SPF check "relies solely on SPF validation of the MAIL FROM identity". — [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989)
- **`-all` can lose forwarded mail:** an SPF hard fail "could cause a message to be rejected early in the SMTP transaction, before any DMARC processing takes place", and such mail never shows in reports. M3AAWG: "SPF records should end in "~all"" and "Publish SPF "-all" on domains that do not send mail". — [RFC 9989 §7.1](https://www.rfc-editor.org/rfc/rfc9989); [M3AAWG 2020](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-email-authentication-recommended-best-practices-09-2020.pdf)
- **SPF limits:** 10 DNS-querying terms, then permerror; "SPF implementations SHOULD limit "void lookups" to two"; one record per name; wildcard SPF beside a wildcard MX, repeated at every explicit name; HELO checking is RECOMMENDED. — [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208)
- **DKIM keys:** "Signers SHOULD use RSA keys of at least 2048 bits"; under 1,024 bits are invalid; rsa-sha1 must not be used. Gmail requires at least 1,024 bits and recommends 2,048. M3AAWG: rotate "at least every six months", keep the old key 7 to 30 days, then retire it by "setting the "p" field to empty" without deleting the selector. — [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301); [Gmail](https://support.google.com/a/answer/81126); [M3AAWG 2019](https://m3aawg.org/DKIMKeyRotation)
- **Ed25519 alone fails:** Exchange Online and Gmail rejected Ed25519-only signatures as a "DKIM fail: syntax error"; with both, Microsoft's reports dropped the DKIM details. — [Hager and Petrlic 2026](https://dx.doi.org/10.14722/madweb.2026.23041) (note dns-fragility-email-auth-2026.md)
- **Answer size matters:** RSA-2048 DKIM keys gave 8 to 9% temp errors at one large receiver when the DNS host's answers carried an authority section, and 0.1 to 0.2% with minimal answers; RSA-4096 gave 11 to 13% on both hosts. An apex TXT set over 1,232 bytes doubled SPF temp errors. — [Hager and Petrlic 2026](https://dx.doi.org/10.14722/madweb.2026.23041)
- **Signing hygiene:** 94.1% of domains didn't sign all seven headers the authors call essential; only 2.2% oversigned any header; an old key left published let old mail be replayed. — [Wang et al. 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/wang-chuhan) (note dkim-deployment-2022.md). Only Yahoo oversigned From among 10 providers. — [Chen et al. 2020](https://www.usenix.org/conference/usenixsecurity20/presentation/chen-jianjun) (note composition-kills-2020.md)
- **Report authorization:** a `rua` outside the policy domain needs `<policy domain>._report._dmarc.<host>`, and a wildcard is allowed. 26% of external destinations lacked it. Google, Yahoo and QQ don't check it, but Amazon, Fastmail and Rspamd do. Only OpenDMARC sent `ruf`, and OpenDMARC rejects DMARC records over 255 characters. — [RFC 9990 §4](https://www.rfc-editor.org/rfc/rfc9990); [Ashiq et al. 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/ashiq) (note dmarc-reporting-2023.md)
- **MTA-STS and DANE:**
  - MTA-STS needs a policy host with a publicly trusted certificate and MX certificates that match the policy's `mx` patterns.
  - `_mta-sts` may be a CNAME, and a provider may host the policy.
  - MTA-STS "MUST NOT" override a failing DANE validation.
  - DANE recommends `3 1 1` and pre-publishing the next key "at least two Times to Live"; it applies only when the MX RRset is DNSSEC-secure.
  — [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461); [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672); [RFC 7671](https://www.rfc-editor.org/rfc/rfc7671)
- **Wildcard SPF is rare and subdomains get spoofed:** 13 of 30 services fell to the subdomain attack, and only one deployed a wildcard SPF. — [Shen et al. 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/shen-kaiwen) (note weak-links-2021.md). 76.1% of top sites' subdomains had no SPF, and about 87% of those domains could be spoofed via subdomains. — [Maroofi et al. 2020](https://dl.ifip.org/db/conf/tma/tma2020/tma2020-camera-paper54.pdf) (note subdomain-protection-2020.md)
- **Parked names:** `v=spf1 -all` and `MX 0 .` at the name and a wildcard, `p=reject`, and no DKIM keys; several parked domains may share one DMARC record by CNAME. — [M3AAWG 2022](https://m3aawg.org/M3AAWG-Protecting-Parked-Domains-BCP-update-2022-06); [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505)
- **Not worth it for burners:**
  - BIMI is still a draft that needs enforcement and, at Gmail, a VMC or CMC.
  - REQUIRETLS is an SMTP option; Postfix added it in 3.11 and says "only a few servers implement REQUIRETLS".
  - ARC is Experimental, though Yahoo and M3AAWG ask forwarders to use it.
  — [Gmail BIMI](https://knowledge.workspace.google.com/admin/security/set-up-bimi); [RFC 8689](https://www.rfc-editor.org/rfc/rfc8689); [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617)

### Inferences
- The tree walk gives each network its own Organizational Domain today through `psd=n`, for receivers that run RFC 9989. RFC 7489 receivers still need the PSL listing, so strict alignment stays until both agree.
- `~all` on the envelope domain and `-all` everywhere else follow from RFC 9989 §7.1 and M3AAWG. DMARC with DKIM, not SPF, is the burner's protection.
- The operator's DNS edge should answer with minimal responses. That one change removes the measured DKIM failures at the operator's own selectors.

### Gaps
- No mailbox provider has said whether it runs RFC 9989's tree walk or honours `psd`.
- No current statement from Gmail on Ed25519 verification was found beyond the 2026 measurement.
- No peer-reviewed study of DKIM key strength after 2022 was found. The .nl registry reported in 2025 that 1,726 of 476,617 records had keys under 1,024 bits; that comes from a blog analysis and is not filed.

## 2. Mailbox-provider sender requirements

### Takeaway
Since 2024, every sender to Gmail and Yahoo needs SPF or DKIM, valid forward and reverse DNS, and low complaint rates. Senders of about 5,000 a day need SPF, DKIM and an aligned DMARC record, and Microsoft has asked the same since May 2025. Gmail counts that volume per primary domain and keeps bulk status forever. Until the PSL listing, every network's burners therefore likely count as one sender under the root.

### Cited Findings
- **Gmail, all senders:** "Set up SPF or DKIM"; valid forward and reverse DNS; "Use a TLS connection"; spam below 0.3%. **Bulk:** "Set up SPF and DKIM"; DMARC "can be set to none"; "the domain in the sender's From: header must be aligned with either the SPF domain or the DKIM domain"; one-click unsubscribe for marketing. — [Gmail](https://support.google.com/a/answer/81126)
- **Gmail's counting and enforcement:** "Messages sent from the same primary domain count toward the 5,000 limit", with the example of a domain and its subdomain counted together; "Senders who meet the above criteria at least once are permanently considered bulk senders"; "Starting November 2025, Gmail is ramping up its enforcement on non-compliant traffic", including "temporary and permanent rejections". — [Gmail FAQ](https://support.google.com/a/answer/14229414)
- **Yahoo:** "Implement both SPF & DKIM"; "at least p=none - DMARC must pass"; "Relaxed alignment is acceptable"; "If you forward emails, implement ARC". — [Yahoo](https://senders.yahooinc.com/best-practices/)
- **Microsoft (Outlook.com, Hotmail, Live), over 5,000 a day:** SPF and DKIM must pass; DMARC "At least p=none and align with either SPF or DKIM"; Junk from 5 May 2025, now rejected with 550 5.7.515. — [Microsoft](https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730); [support page](https://support.microsoft.com/en-us/outlook/fix-ndr-error-550-5-7-515-in-outlook-com)
- **Transport:** Gmail complies with MTA-STS in enforce mode when sending, and no Google statement on DANE was found. Exchange Online validates DANE outbound, has run inbound DANE since October 2024, and added connector modes in 2026. — [Google](https://support.google.com/a/answer/9261504); [Microsoft](https://techcommunity.microsoft.com/blog/exchange/announcing-smtp-dane--mta-sts-connector-modes-in-exchange-online/4501005)

### Inferences
- A burner reply needs an aligned DKIM signature, an SPF pass on its envelope domain, a DMARC record, PTR and TLS. All of this is the operator's to keep, so the check watches the operator's side as much as the person's.
- The 0.3% complaint rate and bulk status are root-wide until the PSL listing, so one network's abuse can hurt every burner.

### Gaps
- The date Outlook.com moved from Junk to rejection isn't published.
- Gmail doesn't define "primary domain"; its example fits a PSL-based organizational domain.

## 3. Rollout and policy

### Takeaway
New domains whose mail is all the operator's can enforce from the first record: `p=reject; sp=reject; np=reject`, MTA-STS `enforce` and TLSA before first use. The none-to-reject ramp exists to find unknown senders, and a fresh burner name has none. A Team's existing domain is different: never weaken its policy, ramp where it has none, and prefer a burner-only subdomain with its own `_dmarc`.

### Cited Findings
- **Reject works:** forged mail reached the inbox 60.5% of the time with no records, 47.3% under `none` and 28.4% under reject, and none of the strict-profile forgeries reached the inbox at Gmail, Yahoo or Hotmail. — [Hu and Wang 2018](https://www.usenix.org/conference/usenixsecurity18/presentation/hu) (note spoofing-end-to-end-2018.md)
- **The ramp:** for domains with general users, publish `none` "for at least a month", then `quarantine` "for an equally long period"; domains whose users "might post messages to mailing lists SHOULD NOT publish ... "p=reject"" without warning them; `p=reject` domains "MUST apply valid DKIM signatures". — [RFC 9989 §7.4](https://www.rfc-editor.org/rfc/rfc9989)
- **Practice:** M3AAWG treats `p=none`, `sp=none` and `pct<100` as "transitional states" and sends parked domains straight to `p=reject`. — [M3AAWG 2020](https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-email-authentication-recommended-best-practices-09-2020.pdf); [M3AAWG 2022](https://m3aawg.org/M3AAWG-Protecting-Parked-Domains-BCP-update-2022-06)
- **Most domains never get past `none`:** 67.9% of DMARC policies were `none` in May 2020 (note email-auth-evolution-2021.md), and about two-thirds of the top million in May 2020 (note forward-pass-2302.07287.md).
- **Lists and forwarding:** Yahoo's 2014 move to reject brought "a heavy number of complaints" (note neither-snow-nor-rain-2015.md). Five providers quarantine rather than reject failing mail (note forward-pass-2302.07287.md). Privacy relays that don't check DMARC let spoofed mail into Gmail's inbox (note arc-forwarding-2022.md).
- **Subdomains:** two of 47 providers ignored the Organizational Domain's DMARC record for subdomains. — [Blechschmidt and Stock 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/blechschmidt) (note extended-hello-2023.md). Some SPF libraries fall back to HELO when the MAIL FROM domain doesn't exist. — note composition-kills-2020.md
- **Use subdomains for delegated sending:** "Domain owners and email operators should make use of subdomains for ... tasks delegated to an external email service provider to avoid the 'too many lookups' issue." — [Ashiq et al. 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/ashiq) (note spf-beyond-the-standard-2024.md)
- **Leaving MTA-STS:** publish `mode: none` with a short `max_age`, then remove after the old `max_age`. None of the 8 largest policy hosts did this. — [RFC 8461 §8.3](https://www.rfc-editor.org/rfc/rfc8461); [Ashiq et al. 2025](https://doi.org/10.1145/3730567.3732916) (note mta-sts-deployment-2025.md)

### Inferences
- Burners keep `reject` and accept that some list posts won't go through; the help text says so.
- On custom domains, a burner-only subdomain removes the conflict with the Team's own mail. It can be delegated whole and can start at reject.

### Gaps
- No study measures how often mailing lists drop or rewrite posts from `p=reject` domains in 2026.

## 4. Checking

### Takeaway
Check DNS from three places: each authoritative server directly; two or three DNSSEC-validating resolvers; and sender-like probes of the MTA-STS policy, the MX certificate and the TLSA. Confirm end to end with evidence the operator already receives: DMARC and TLS reports, bounce codes, and a daily canary per sending path. Prompt only when a failure outlasts the caches and repeats. Misconfiguration is common, people seldom fix it when told, and it persists unnoticed, so an automatic check with a one-tap fix fits the evidence.

### Cited Findings
- **SPF errors:**
  - 2.9% of records (211,018), of which 49,421 were lookup-limit errors and 38,296 syntax errors; 34.7% allowed over 100,000 IPs; 5.9% lacked a restrictive `all`. Notification fixed 3.3% in two weeks, and lookup errors fell only 1.60%. — [Czybik et al. 2023](https://doi.org/10.1145/3618257.3624827) (note lazy-gatekeepers-2502.08240.md)
  - 7.7% evaluation errors against 0.4% syntax errors; 6.5% need over 10 lookups, 83.7% of them through two hosting providers' includes; 0.15% have multiple records. — note spf-beyond-the-standard-2024.md
  - 8.4% of records erroneous, 63.15% of those over 10 lookups and 30.74% duplicate records; 51.7% allow over 65,536 addresses. — [Wang et al. 2024](https://dx.doi.org/10.14722/ndss.2024.23113) (note breakspf-2024.md)
  - 13.0% invalid in May 2020. — [Tatang et al. 2021](https://doi.org/10.1145/3471621.3471842) (note email-auth-evolution-2021.md)
- **DKIM:** 2.9% of DKIM-enabled top-1M domains broken; 84% of keys at 1,024 bits or less; 66.9% shared keys; 8.4% to 8.6% unrotated for five years; 2,522 domains with several records at one selector, which Outlook and Yahoo treat as invalid. — note dkim-deployment-2022.md
- **DMARC:** 26% of external report destinations unauthorized (note dmarc-reporting-2023.md); 9,873 DMARC syntax errors and 4,804 duplicate records (note extended-hello-2023.md).
- **MTA-STS:**
  - 29.6% of 68,030 domains misconfigured, 3.2% of those enough to fail delivery.
  - 37.8% of self-managed policy servers misconfigured against 4.9% of third-party ones.
  - 63% of stale `mx` patterns followed an MX change, and only 1 domain drifted when one provider ran both MX and policy, against 640 with two.
  - 10% fixed after notification.
  — note mta-sts-deployment-2025.md
- **DANE:** 36% of TLSA records unvalidatable and 14.17% mismatched; 94.2% of rollovers failed at least once; expired RRSIGs caused 70% of DNSSEC failures. — [Lee et al. 2020](https://www.usenix.org/conference/usenixsecurity20/presentation/lee-hyeonmin) (note dane-email-2020.md). Over 30% invalid when self-managed against about 1% when outsourced; missing DS caused 98.6% to 99.5% of DNSSEC failures; errors "persistent and go unnoticed"; intermittent errors clear "as the TTL expires, making it hard for administrators ... to detect". — [Lee et al. 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/lee) (note dane-mismanagement-2022.md)
- **Receivers differ:**
  - 85% of receiving domains checked SPF, 82% DKIM and 54% DMARC; 5% checked HELO.
  - 28% made all 46 lookups of a 46-lookup record; 97% exceeded two void lookups.
  - With two SPF records, 23% followed one.
  - Only 49% fetched a policy from IPv6-only name servers.
  — [Deccio et al. 2021](https://doi.org/10.1145/3485983.3494868) (note sender-validation-2021.md)
  - 58.5% of providers validated DNSSEC, but only 4 of 13 large ones; 89.7% accepted invalid certificates. — [Holzbauer et al. 2022](https://www.usenix.org/conference/atc22/presentation/holzbauer) (note email-delivery-2022.md)
- **Caches:** most resolvers honour TTLs. About 10% follow the parent's TTL and about 2.25% are sticky; 15% of answers showed a 21,599 s cap. The authors recommend at least 1 hour. — [Moura et al. 2019](https://doi.org/10.1145/3355369.3355568) (note dns-ttl-2019.md). Negative answers are cached for the smaller of the SOA minimum and the SOA's TTL. — [RFC 2308 §5](https://www.rfc-editor.org/rfc/rfc2308)
- **Redundancy hides breakage:** about 14% of domains had a lame delegation; "DNS redundancy may obscure configuration issues", so check each server. — [Akiwate et al. 2020](https://doi.org/10.1145/3419394.3423623) (note lame-delegations-2020.md)
- **Verify at the source:** "DNS verification MUST be treated as the authoritative signal of success"; query "the authoritative name servers directly". — [draft-ietf-dconn-domainconnect-04 §8.4](https://datatracker.ietf.org/doc/draft-ietf-dconn-domainconnect/)
- **End-to-end signals:**
  - DMARC aggregate reports are "daily (or more frequent)" (RFC 9990); TLS reports cover "a full day" (RFC 8460), and only Google and Microsoft send them (note mta-sts-deployment-2025.md).
  - "administrators can periodically check DMARC reports to detect if there exist emails sent from uncommonly used IP addresses" (note breakspf-2024.md).
  - Gmail's compliance dashboard lags up to 7 days and covers primary domains only.
- **Repeated alerts wear out:** more repeats went with lower acceptance (factury note alert-fatigue-2017.md).

### Inferences
- A record is "set" when every authoritative server serves it correctly. It is "visible" only after the old answer's TTL or the negative TTL has passed. A prompt needs two failing checks an hour or more apart, both past that window.
- Transport errors (timeouts, SERVFAIL) retry with backoff; they are not findings until they persist for hours. A bogus DNSSEC answer at a URnetwork zone is an outage for operators, not a prompt for people.
- What the operator can't control (includes, a Team's DNS host, a Team's cluttered apex) is where errors persist. Delegation moves most of it into the operator's control.

### Gaps
- No peer-reviewed measurement of TLS-RPT reports themselves was found; Tatang et al.'s 2021 MTA-STS paper is known only from a citation.
- No study measures alarm thresholds for DNS monitoring; the persistence and grace rules are inferred from the TTL and DANE papers.

## 5. Tap to fix where DNS is hosted elsewhere

### Takeaway
Make one change at the Team's DNS host that hands the mail records to the operator: CNAMEs (or NS) for DKIM, `_mta-sts`, `mta-sts` and `_smtp._tls`, and `include:` for SPF. Every later fix is then an operator write. Apply that change in one tap through Domain Connect where the host supports it, about 20 providers holding 35% of .com in May 2024. Elsewhere, show records to copy and a Check now button. Provider APIs are workable only on hosts that scope credentials by record, and only with the token on the person's device.

### Cited Findings
- **Domain Connect:** service providers "are not assumed to be trusted by default"; templates "define and restrict the permitted scope"; the synchronous flow applies a template after the person consents at their DNS host. Most DNS providers implement only the synchronous flow, and the OAuth flow needs a manual registration with each. The working-group draft is at -04 (October 2026), past its June 2026 milestone. — [draft-ietf-dconn-domainconnect-04](https://datatracker.ietf.org/doc/draft-ietf-dconn-domainconnect/); [original specification](https://github.com/Domain-Connect/spec)
- **Who supports it:** "Approximately twenty DNS providers have implemented it, including GoDaddy, IONOS, Cloudflare, Squarespace Domains, wordpress.com, and Plesk", managing "35% of the .com zone" in May 2024. — [APNIC blog, December 2025](https://blog.apnic.net/2025/12/24/domain-connect-a-missing-piece-in-the-dns-toolbox/). domainconnect.org lists 11 live providers, Vercel and NameSilo among them. — [domainconnect.org](https://www.domainconnect.org/dns-providers)
- **Onboarding:** templates go through a public repository's review and then each provider's own. Cloudflare supports only the synchronous flow, requires signed requests, and picks up templates within 8 hours. Other providers publish no timeline. — [Cloudflare](https://developers.cloudflare.com/dns/reference/domain-connect/); [Templates repository](https://github.com/Domain-Connect/Templates)
- **Risks in the protocol:** a template can be "applied with such a "host" value to redirect one of these underscored names", delegating "certificate issuance, DKIM key publication, or DMARC policy" while looking ordinary; SPF belongs in the computed SPFM type, not a template's TXT. — [draft §11.3, §9.4](https://datatracker.ietf.org/doc/draft-ietf-dconn-domainconnect/)
- **APIs:**
  - Route 53 IAM conditions limit changes to named records, types and actions.
  - Google Cloud DNS supports IAM Conditions per record set.
  - Azure RBAC applies to "an individual record set".
  - Cloudflare tokens scope to zones, not records.
  — [Route 53](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-rrset-conditions.html); [Google Cloud DNS](https://docs.cloud.google.com/dns/docs/zones/iam-per-resource-zones); [Azure DNS](https://learn.microsoft.com/en-us/azure/dns/dns-protect-zones-recordsets); [Cloudflare](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)
- **Delegation is common practice:**
  - `_mta-sts` by CNAME, with the provider serving the policy under a certificate for the customer's policy host (RFC 8461 §8.2).
  - DKIM selectors by CNAME at Microsoft 365, which pre-publishes an inactive second selector for rotation, and at Amazon SES (vendor docs).
  - `_dmarc` by CNAME in M3AAWG's parked-domain example.
  - Hosted DMARC and MTA-STS vendors use the same CNAMEs (vendor).
- **Who runs it matters:** third-party-run MTA-STS policy servers failed 4.9% of the time against 37.8% self-managed (note mta-sts-deployment-2025.md). Outsourced DANE was 99% correct against over 30% invalid self-managed (note dane-mismanagement-2022.md).
- **Dangling and lame records:**
  - 791 dangling records were confirmed, over 90% exploitable for over a year. The fix is "a safer isolated name space for each user of a service". — [Liu et al. 2016](https://doi.org/10.1145/2976749.2978387) (note dangling-dns-2016.md)
  - 88% of the name-server domains behind lame delegations could be bought. — note lame-delegations-2020.md
- **Commercial connect services:** one "supports 60+ DNS providers with direct API login" and "logs in automatically and applies the records on their behalf" (vendor). — [Entri](https://developers.entri.com/connect/overview)

### Inferences
- Delegation is what makes tap to fix a single tap after the first. It also concentrates the work where the measurements show it goes right: operator-run policy and keys.
- Domain Connect suits the first, one-time change: no stored secret, and the person approves at their own DNS host. Its onboarding is a wait on each provider, and the consent screen must name underscore delegations plainly.
- Signing in to a person's DNS host on their behalf, or keeping their zone-wide tokens, conflicts with a privacy product's model.

### Gaps
- No published onboarding times for GoDaddy, IONOS and the other providers.
- No list of which providers offer the asynchronous flow today.
- No study measures how often people complete DNS changes through Domain Connect against copying records. The APNIC post cites a 50% failure rate for small businesses setting up an office mail service by hand, a figure from its own source that we didn't trace.

## What this means for the design

### Records by domain kind
1. **URnetwork-hosted zones** (network names, burner labels, Community zones hosted the same way): the full set in standards.md §2.1 and §2.2.
   - Add to what exists: `psd=n` at each network's `_dmarc`; `v=spf1 -all` at `*` and wherever `*`'s records are copied; `v=spf1 a -all` at each HELO name; `~all` on `b.<net>.<root>`; minimal DNS answers.
   - Retired DKIM keys keep their selector with `p=` for a window before removal.
2. **Team custom domains:**
   - One-time delegation (standards.md §2.3): NS or CNAMEs for DKIM, CNAMEs for `_mta-sts`, `mta-sts` and `_smtp._tls`, an SPF `include:` where the envelope is under the custom domain, and a CNAMEd `_dmarc` only on a burner-only subdomain.
   - The Team's own `_dmarc` is never weakened.
   - DANE counts only if the Team's zone is signed.
3. **Names that take no mail:** null MX, `v=spf1 -all` and `p=reject`, each with wildcard twins; no DKIM.

### The regular check
- What it reads, and when "not set" or "wrong" applies: standards.md §5.1. Every record is evaluated as a receiver would, including recursive SPF limits, answer sizes and the report authorization.
- Where it looks: each authoritative server, validating resolvers, and sender-like probes.
- Cadence:
  - URnetwork zones at every write, daily from outside, and hourly for shared records.
  - Custom domains daily; after a failure at 15 minutes, 1 hour, 6 hours, then daily; after a fix, the authoritative servers every 30 seconds for up to 10 minutes.
  - Rotations at publication and after two TTLs.
- State: the last result per record, with time, source and DNSSEC state, plus a short history, so intermittent failures show.

### The prompt
- One prompt per domain, updated in place, raised only after two failing checks past the cache window.
- URnetwork zones repair themselves; the prompt appears only when repair needs the person.
- Custom domains: "Fix" opens Domain Connect when the DNS host supports it, else the copy-and-check view.
- After delegation, later fixes need no step at the DNS host.

### Measures
- Share of burner domains passing every record, by domain kind.
- Time from a detected failure to fixed.
- Prompts shown against prompts that resolved before anyone tapped (false alarms).
- DMARC pass rate in aggregate reports and the canary's Authentication-Results.
- Custom domains delegated through Domain Connect against copying.
