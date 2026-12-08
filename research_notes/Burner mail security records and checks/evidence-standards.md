# Evidence for question 1: the records and their correct values (standards and best practice)

The RFC quotes below were copied from the plain-text RFCs fetched from rfc-editor.org on 2026-12-08 and checked against them; section numbers are the RFCs' own. The M3AAWG quotes were checked against the PDFs M3AAWG serves (links below), fetched the same day. Every quote is exact; "..." marks a cut. The papers' evidence is in the three `evidence-papers-*.md` files beside this one.

## DMARC is now a Proposed Standard (RFC 9989, RFC 9990, RFC 9991, May 2026)

Links: https://www.rfc-editor.org/rfc/rfc9989 ; https://www.rfc-editor.org/rfc/rfc9990 ; https://www.rfc-editor.org/rfc/rfc9991 ; DMARC.org's announcement: https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/

- RFC 9989 header: "Request for Comments: 9989 ... Obsoletes: 7489, 9091 ... Category: Standards Track ... May 2026". RFC 9990 and RFC 9991 also say "Obsoletes: 7489" and "Standards Track", May 2026.
- DMARC.org: "On May 20th, 2026 the IETF's RFC Editor published three documents that update the DMARC protocol."
- Tags (RFC 9989 §4.7): `p` is "RECOMMENDED for DMARC Policy Records"; "If this tag is not present in an otherwise syntactically valid DMARC Policy Record, then the record is treated as if it included "p=none"".
- `np` (§4.7): "Domain Owner Assessment Policy ... for non-existent subdomains of the given Organizational Domain ... If the "np" tag is absent, the policy specified by the "sp" tag (if the "sp" tag is present) or the policy specified by the "p" tag (if the "sp" tag is not present) MUST be applied for non-existent subdomains."
- Non-existent (§3.2.13): "if the response code received for a query for a domain name is NXDOMAIN, then the domain name and any possible subdomains do not exist." (So under a wildcard, every name exists and `np` never applies there.)
- `sp` (§4.7): "Note that "sp" will be ignored for DMARC Policy Records published on subdomains of Organizational Domains and PSDs due to the effect of the DMARC policy discovery".
- `psd` (§4.7): "n: The DMARC Policy Record is published for a domain that is not a PSD, but it is the Organizational Domain for itself and its subdomains." "y: PSOs include this tag with a value of "y" to indicate that the domain is a PSD." Default "u".
- `t` (§4.7): "y: A request that the actor performing the DMARC validation check not apply the policy ... if the policy is "reject" and the value of the "t" tag is "y", a policy of "quarantine" will be applied to failing messages".
- `pct` removed (Appendix A.6): "Operational experience showed that the "pct" tag was usually not accurately applied, unless the value specified was either 0 or 100 (the default)".
- `rua` (§4.7): "If the tag is not provided, Mail Receivers MUST NOT generate aggregate feedback reports for the domain."
- Tree walk (§4.10): "Rather than just using a PSL to help identify an Organizational Domain, this update defines a discovery technique known colloquially as the "DNS Tree Walk"." "Author Domains with more than eight labels do not result in more than eight DNS queries."
- Organizational Domain selection (§4.10.2): "If a valid DMARC Policy Record contains the "psd" tag set to "n" ("psd=n"), this is the Organizational Domain, and the selection process is complete." "If a valid DMARC Policy Record, other than the one for the domain where the Tree Walk started, contains the "psd" tag set to "y" ("psd=y"), the Organizational Domain is the domain one label below this one in the DNS hierarchy".
- Policy discovery (§4.10.1): "The DMARC Policy Record to be applied ... will be the record found at any of the following locations, listed from highest preference to lowest: The Author Domain; The Organizational Domain of the Author Domain; The PSD of the Author Domain".
- DNS errors (§4.10.1): "Handling of DNS errors when querying for the DMARC Policy Record is left to the discretion of the Mail Receiver."
- SPF identity (§4.4.2): "DMARC relies solely on SPF validation of the MAIL FROM identity." DMARC.org: "DMARC SPF now uses only the MAIL FROM address, with no fallback to HELO."
- SPF `-all` and early rejection (§7.1): "an SPF hard fail ("-") prefix on a sender's SPF mechanism, such as "-all", could cause a message to be rejected early in the SMTP transaction, before any DMARC processing takes place ... messages rejected early in the SMTP transaction will never appear in aggregate DMARC reports".
- p=reject and indirect mail (§7.4): "It is therefore critical that domains that publish "p=reject" MUST NOT rely solely on SPF to secure a DMARC pass and MUST apply valid DKIM signatures to their messages." "It is therefore critical that domains that host users who might post messages to mailing lists SHOULD NOT publish Domain Owner Assessment Policies of "p=reject". Any such domains wishing to publish "p=reject" SHOULD first take advantage of DMARC aggregate report data ... first by publishing "p=none" for at least a month, followed by publishing "p=quarantine" for an equally long period of time".
- Receivers (§7.4): "Mail Receivers MUST NOT reject incoming messages solely on the basis of a "p=reject" policy by the sending domain."
- Ramp for existing senders (§5.1.7): "it may take many months of consuming DMARC aggregate reports before a Domain Owner reaches the point where it is sure that it is properly authenticating all of its mail".
- External report destinations (RFC 9990 §4): the receiver queries "<policy domain>._report._dmarc.<destination host>"; "Where the above algorithm fails to confirm that the external reporting was authorized by the Report Consumer, the URI MUST be ignored". "A Report Consumer that is willing to receive reports for any domain can use a wildcard DNS record. For example, a TXT resource record at "*._report._dmarc.example.com" containing at least "v=DMARC1"". "If the Report Consumer is overcome by volume, it can simply remove the confirming DNS record. However, due to positive caching, the change could take as long as the Time to Live (TTL) on the record to go into effect."
- Report metadata (RFC 9990 §7.1): "Some potential exists for report recipients to perform traffic analysis, making it possible to obtain metadata about the Receiver's traffic."
- Failure reports (RFC 9991 §7): "many large-scale providers limit or entirely disable the generation of failure reports, preferring to rely on aggregate reports". §7.1: "failed-message reporting is capable of exposing the entire message to the Report Consumer." "when message forwarding arrangements exist, Domain Owners requesting reports may receive information about mail forwarded to domains that were not originally part of their messages' recipient list."

## SPF (RFC 7208, April 2014, Standards Track)

Link: https://www.rfc-editor.org/rfc/rfc7208

- Lookup limit (§4.6.4): "the "include", "a", "mx", "ptr", and "exists" mechanisms, and the "redirect" modifier. SPF implementations MUST limit the total number of those terms to 10 during SPF evaluation ... If this limit is exceeded, the implementation MUST return "permerror"."
- Per-mx limit (§4.6.4): "the evaluation of each "MX" record MUST NOT result in querying more than 10 address records".
- Void lookups (§4.6.4): "SPF implementations SHOULD limit "void lookups" to two. ... Exceeding the limit produces a "permerror" result."
- One record (§3.2): "A domain name MUST NOT have multiple records that would cause an authorization check to select more than one record."
- Size (§3.4): "If the size of the DNS message, the combined length of the DNS name and the text of all the records of a given type is under 450 octets, then DNS answers ought to fit in UDP packets."
- Wildcards (§3.5): "If a zone includes wildcard MX records, it might want to publish wildcard declarations ... the declaration MUST be repeated for any host that has any RR records at all, and for subdomains thereof."
- HELO (§2.3): "It is RECOMMENDED that SPF verifiers not only check the "MAIL FROM" identity but also separately check the "HELO" identity ... since SPF records published for "HELO" identities refer to a single host, when available, they are a very reliable source of host authorization status."
- `ptr` (§5.5 heading): ""ptr" (do not use)".

## DKIM (RFC 6376, September 2011; RFC 8301, January 2018; RFC 8463, September 2018)

Links: https://www.rfc-editor.org/rfc/rfc6376 ; https://www.rfc-editor.org/rfc/rfc8301 ; https://www.rfc-editor.org/rfc/rfc8463

- Revocation (RFC 6376 §3.6.1): "p= Public-key data (base64; REQUIRED). An empty value means that this public key has been revoked."
- Testing flag (§3.6.1): "y This domain is testing DKIM. Verifiers MUST NOT treat messages from Signers in testing mode differently from unsigned email, even should the signature fail to verify."
- Algorithms (RFC 8301 §3.1): "Signers MUST sign using rsa-sha256. ... rsa-sha1 MUST NOT be used for signing or verifying."
- Key sizes (RFC 8301 §3.2): "Signers MUST use RSA keys of at least 1024 bits for all keys. Signers SHOULD use RSA keys of at least 2048 bits. Verifiers MUST be able to validate signatures with keys ranging from 1024 bits to 4096 bits ... Verifiers MUST NOT consider signatures using RSA keys of less than 1024 bits as valid signatures."
- Ed25519 (RFC 8463 §6): "For backward compatibility, signers can add multiple signatures that use old and new signing algorithms. Since there can only be a single key record in the DNS for each selector, the signatures have to use different selectors".

## MTA-STS (RFC 8461) and TLS-RPT (RFC 8460), September 2018, Standards Track

Links: https://www.rfc-editor.org/rfc/rfc8461 ; https://www.rfc-editor.org/rfc/rfc8460

- With DANE (RFC 8461 §2): "senders who implement MTA-STS validation MUST NOT allow MTA-STS Policy validation to override a failing DANE validation."
- Delegation (§3.1): "The "_mta-sts" record MAY return a CNAME that points (directly or via other CNAMEs) to a TXT record, in which case senders MUST follow the CNAME pointers. This can be used for policy delegation".
- max_age (§3.2): "maximum value of 31557600 ... it is expected that this value typically be in the range of weeks or greater."
- Certificate (§4.2): "The certificate presented by the receiving MTA MUST not be expired and MUST chain to a root CA that is trusted by the Sending MTA. The certificate MUST have a subject alternative name (SAN) ... matching the hostname".
- Updates (§8.1): "Recipients SHOULD also update the HTTPS policy body before updating the TXT record; this ordering avoids the risk that senders, seeing a new TXT record, mistakenly cache the old policy from HTTPS."
- Delegated policy host (§8.2): "the policy endpoint ("https://mta-sts.user.example/.well-known/mta-sts.txt" in this example) must still present a certificate valid for the Policy Host ("mta-sts.user.example"), and not for that host at the provider's domain".
- Removal (§8.3): "Publish a new policy with "mode" equal to "none" and a small "max_age" (e.g., one day)" and remove the TXT and endpoint only "When all previously served policies have expired".
- TLS-RPT record (RFC 8460 §3): `_smtp._tls.example.com. IN TXT "v=TLSRPTv1;rua=mailto:reports@example.com"`; "The report SHOULD cover a full day, from 00:00-24:00 UTC." Result types include "certificate-host-mismatch", "tlsa-invalid", "dnssec-invalid", "sts-policy-invalid" and "validation-failure" (§4.3).

## DANE for SMTP (RFC 7672, RFC 7671, October 2015, Standards Track)

Links: https://www.rfc-editor.org/rfc/rfc7672 ; https://www.rfc-editor.org/rfc/rfc7671

- Parameters (RFC 7672 §3.1): "we RECOMMEND the use of "DANE-EE(3) SPKI(1) SHA2-256(1)", with "DANE-TA(2) Cert(0) SHA2-256(1)" TLSA records as a second choice".
- Insecure MX (§2.2.1): "If the MX RRset is "insecure" and DANE TLS is not mandatory, the SMTP client is free to use pre-DANE opportunistic TLS (possibly even cleartext)." And: "when a hosting provider has a signed DNS zone and publishes TLSA records for its SMTP servers, hosted domains that are not signed may still benefit from the provider's TLSA records" (a client "MAY elect" to do so).
- Rollover (RFC 7671 §8.1): records for the future keys are added "at least two Times to Live (TTLs) or longer before the new chain is deployed. This allows the obsolete RRset to age out of client caches".
- One change at a time (§8.4): "server operators updating TLSA records should make one change at a time."
- TTL (§13): "Publish TLSA RRsets with TTLs that are short enough to limit unplanned service disruption to an acceptable duration."

## REQUIRETLS (RFC 8689, November 2019), ARC (RFC 8617, July 2019), null MX (RFC 7505, June 2015)

- RFC 8689 abstract: REQUIRETLS "asserts a request on the part of the message sender to override the default negotiation of TLS, either by requiring that TLS be negotiated when the message is relayed or by requesting that recipient-side policy mechanisms such as MTA-STS and ... DANE be ignored". It is an SMTP option and a header field, not a DNS record.
- Postfix's REQUIRETLS README (fetched 2026-12-08 from the uu.nl mirror, https://www.postfix.cs.uu.nl/REQUIRETLS_README.html): "Support for REQUIRETLS was added in Postfix 3.11"; it says "only a few servers implement REQUIRETLS" and "many MTAs support STARTTLS but not REQUIRETLS". [extract, via the fetch tool's quotation]
- RFC 8617 is "Category: Experimental".
- RFC 7505 §4.2: "mail systems SHOULD NOT publish a null MX record for domains that they use in RFC5321.MailFrom or RFC5322.From addresses." §4.1: receivers rejecting a null-MX sender "SHOULD use a 550 reply code ... and a 5.7.27 enhanced status code".

## DNS caching rules for the check (RFC 2308, RFC 8020)

- RFC 2308 §5: the negative answer's TTL "is taken from the minimum of the SOA.MINIMUM field and SOA's TTL."
- RFC 8020 abstract: "when a DNS resolver receives a response with a response code of NXDOMAIN, it means that the domain name which is thus denied AND ALL THE NAMES UNDER IT do not exist."

## Interoperability with indirect mail (RFC 7960, September 2016, Informational)

- RFC 9989 §7.4 cites it: "the use of "p=reject" can be incompatible with and cause interoperability problems to indirect message flows such as "alumni forwarders", role-based email aliases, and mailing lists across the Internet."

## M3AAWG best practices

Links (PDFs fetched 2026-12-08): Email Authentication Recommended Best Practices, September 2020, https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-email-authentication-recommended-best-practices-09-2020.pdf ; Best Practices for Managing SPF Records, August 2017, https://www.m3aawg.org/sites/default/files/doc_files/m3aawg_managing-spf_records-2017-08.pdf ; DKIM Key Rotation Best Common Practices, updated March 2019, https://m3aawg.org/DKIMKeyRotation ; Best Practices for Implementing DKIM To Avoid Key Length Vulnerability, revised July 2017, https://m3aawg.org/Implement-DKIM-BP ; Protecting Parked Domains Best Common Practices, updated June 2022, https://m3aawg.org/M3AAWG-Protecting-Parked-Domains-BCP-update-2022-06. RFC 9989 cites the first two as [M3AUTH] and [M3SPF].

- Senders' checklist (2020, p. 4): "Publish SPF records for MAIL FROM and EHLO domains. SPF records should end in "~all". SPF records should not authorize more IPs than necessary. ... Publish SPF "-all" on domains that do not send mail."
- DMARC (2020, p. 4): "Policy statements should be "p=reject" where possible, "p=quarantine" otherwise. "p=none", "sp=none", and pct<100 should only be viewed as transitional states". "DMARC policy records should include a rua tag."
- Failure reports (2020, p. 6): "DMARC failure reports are neither sent by most receivers nor terribly useful to most domain owners. For that reason, the inclusion of a ruf tag in the DMARC policy record is optional."
- Per-customer keys (2020, p. 5): "ESPs should use distinct DKIM keys for each customer."
- Receivers (2020, p. 7): "an SPF Fail verdict (which occurs when the SPF record ends in "-all" and the SPF check does not pass) should not result in a message rejection until after DMARC has been evaluated", except "when an SPF record indicates no allowed use, specifically "v=spf1 -all"".
- Intermediaries (2020, p. 6): "Implement ARC." and mailing lists rewrite the From header when the poster's domain "publishes a DMARC policy".
- SPF hygiene (2017): "Avoid the use of all or +all directives"; "Do not use the "ptr" directive"; "Avoid the use of "a" or "mx" directives unless absolutely required"; "an include from an untrusted party is a vector for a bad actor to inject" addresses.
- Rotation (2019, p. 1): "DKIM keys should be rotated at least every six months."
- Retiring a key (2019, p. 7): "The first public key should be kept unchanged in the DNS for a minimum of seven days, and up to 30 days, then retired by setting the "p" field to empty ("... p="). Do not delete the selector entry for public key 1."
- Pre-published next key (2019, p. 7): "First, generate two key pairs and publish them in your DNS. Wait for the DNS modification(s) to propagate before signing any email."
- Key length (2017): "Use a minimum of a 1024-bit key length"; "shorter keys, such as 512-bit, have a higher vulnerability and can be cracked within 72 hours using inexpensive cloud services." 2019 rotation BCP, p. 2: "2048-bit keys are considered to be immune to cracking in today's computing environment."
- Test mode (2017): "Experience has shown that several mail providers ignore the presence of the DKIM signature when they find "t=y"."
- Parked names (2022, p. 2): "Any domain that never sends email ... should publish an SPF TXT record in DNS that is referred to as a "naked" -all"; wildcard example `*.example.com TXT "v=spf1 -all"`; "There is no need to publish any DKIM record for a parked domain and in fact none should be published."; DMARC "should publish a DMARC TXT record in DNS that specifies "p=reject""; null MX `example.com MX 0 .` and "To work on all subdomains, a wildcard should be used: *.example.com MX 0 ."
- Shared policy by CNAME (2022, p. 4, example c): `_dmarc.example.com. CNAME _dmarc.parked.example.net.` with the policy TXT at `_dmarc.parked.example.net`.

## Could not confirm

- Which mailbox providers implement RFC 9989's tree walk and `psd` today. No Gmail, Microsoft or Yahoo statement was found (search on 2026-12-08).
- Gmail's support for Ed25519 DKIM verification; no current Google statement was found.
- Whether ARC (RFC 8617) will be retired. The IETF DKIM working group's DKIM2 drafts (draft-ietf-dkim-dkim2-spec-09, last updated 2026-11-01, https://datatracker.ietf.org/doc/draft-ietf-dkim-dkim2-spec/) aim to address SPF, DKIM, DMARC and ARC shortcomings; they are not RFCs.
- BIMI is still an Internet-Draft (draft-brand-indicators-for-message-identification-15, October 2026, https://datatracker.ietf.org/doc/draft-brand-indicators-for-message-identification/).
