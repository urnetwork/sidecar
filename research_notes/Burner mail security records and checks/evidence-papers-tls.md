# Evidence from the papers: DANE, MTA-STS, TLS reports, sender behaviour and lame delegations

Quotes and numbers checked against each paper's PDF on 2026-12-08. Page numbers are as given in each factury note (`factury/research/papers/<note>.md`): the printed proceedings pages for the USENIX and IMC 2020 papers, and the article's own pages for the IMC 2025 paper.

## DANE in email, 2017 to 2019 (Lee, Girish, van Rijswijk-Deij, Kwon and Chung, USENIX Security 2020) — note dane-email-2020.md

Links: https://www.usenix.org/conference/usenixsecurity20/presentation/lee-hyeonmin ; read: https://www.usenix.org/system/files/sec20-lee-hyeonmin.pdf (no open license; no copy kept)

- "we found that 36% of TLSA records cannot be validated due to missing or incorrect DNSSEC records, and 14.17% of them are inconsistent with their certificates" (p. 613)
- "Interestingly, we observe that 18.5% of the signed TLSA records do not have DS records." (p. 620)
- "the average failure rate of the SMTP servers due to unimplemented STARTTLS is less than 0.2%, while the failure rate due to missing DS records is 20%." (p. 620)
- "we find that expired RRSIGs are the primary reason (70% of the failures) and the other 30% are due to non-existent DNSKEYs" (p. 621), of an average DNSSEC failure rate of 0.47% (p. 621)
- "we find that on average 14.17% of the certificates cannot be validated due to a mismatch with their corresponding TLSA records; 2.7% of these errors are caused by a wrong Selector or Certificate Usage." (p. 621)
- "on average 18% of .com, .net, .org and 39% of .nl domains did not fully deploy TLSA records in our oldest snapshot, which implies that these domains were susceptible to downgrade attacks" (p. 618)
- "we observe that the vast majority of them (1,257 or 94.2%) experience at least one validation failure during their rollovers. From further investigation, we observe that 939 of them (74.7%) introduced new certificates and the corresponding TLSA records at the same time without considering the TTL of the TLSA records or only introduced new TLSA records after changing certificates." (p. 622)
- "administrators need to add a new TLSA record on the DNS server in advance, and need to install the new certificate in their SMTP server manually after waiting at least two TTLs." (p. 622)
- "we find that none of the 24 email service providers correctly verify presented certificates" (p. 625); "we find that only four email service providers (mail.com, comcast.net, gmx.com, tutanota.com) actually fetch TLSA records." (p. 625)
- PKIX-TA and PKIX-EE "only provide illusory incremental security over DANE-TA or DANE-EE" (p. 615)

## DANE mismanagement, 2019 to 2021 (Lee, Ashiq, Müller, van Rijswijk-Deij, Kwon and Chung, USENIX Security 2022) — note dane-mismanagement-2022.md

Links: https://www.usenix.org/conference/usenixsecurity22/presentation/lee ; read: https://www.usenix.org/system/files/sec22-lee.pdf (no open license; no copy kept)

- "99% of domains that outsource their SMTP servers manage DANE correctly. However, the invalid ratio jumps to more than 30% when SMTP servers are self-managed." (p. 2)
- "the majority of TLSA records (99%) that experience DNSSEC validation issues are missing DS records" (p. 2); 624 (99.5%) in SSDO and 866 (98.6%) in SSDS (p. 8)
- "such errors do not tend to be fixed over time; they seem to be persistent and go unnoticed by the administrators." (p. 8)
- "the percentages reach up to 70% and 73% in SSDS and SSDO respectively, which indicates that the majority of mismatches between TLSA records and certificates are due to TLSA records that have not been updated timely." (p. 8)
- "SMTP servers must publish the new TLSA records in advance, at least two TTLs before moving on to the new certificate" (p. 9)
- "more than 87% of SMTP servers in each case perform rollovers incorrectly at least once during our measurement period." (p. 9); Table 3: wrong rollovers 92.1% (SO), 87.3% (SSDO), 91.6% (SSDS); late introduction of the new TLSA 84.7%, 72.1%, 82.7%; no introduction 22.8%, 36.1%, 32.9% (p. 10)
- "many of these automated tools such as certbot reissue a certificate with a new private and public key by default" (p. 10)
- "93% of the TTLs of TLSA records are less than 1 day" (p. 5)
- "this issue resolves itself as the TTL expires, making it hard for administrators of the SMTP servers to detect such intermittent errors." (p. 13)
- "we find that only 5 DNS operators (Cloudflare, GoDaddy, 1&1, Network Solutions, OVH) do support both API and TLSA records" (p. 14); CDS and CDNSKEY "have been hardly adopted by registries" (p. 14, footnote 14)
- "we find that 3,051 (49.2%) SMTP servers fail in deploying DANE successfully in their first deployments" (p. 13)

## MTA-STS deployment and management, 2021 to 2024 (Ashiq, Fiebig and Chung, IMC 2025) — note mta-sts-deployment-2025.md

Links: https://doi.org/10.1145/3730567.3732916 ; read: https://vtechworks.lib.vt.edu/server/api/core/bitstreams/c59213e0-5405-4e25-b69b-be0d7d6c6673/content (CC BY 4.0; copy kept as mta-sts-deployment-2025.pdf)

- "out of 68K domains with MTA-STS record, 29.6% of domains were incorrectly configured, while 3.2% of these should encounter email delivery failure from MTA-STS supporting senders." (p. 1)
- "In our latest snapshot, 35% of self-managed and 3.9% of third-party policy servers fail to complete the TLS handshake." (p. 2)
- "In our latest snapshot, 1,393 (4.9%) third-party managed servers were misconfigured, compared to 9,588 (37.8%) self-managed servers" (p. 6)
- "For self-managed domains, the majority of TLS errors (8,385, 94.5%) stem from Common Name or Subject Alternative Name mismatches" (p. 7)
- "203 (61%) have an invalid id which is not permitted by RFC8461" (p. 6), of 331 record errors among 68,030 domains (p. 6)
- "Across all snapshots, 70-85% of errors are related to misconfigured policy servers." (p. 9)
- "a majority (644, 63%) of these unmatched mx patterns stem from obsolete MX records where domain owners did not update their policy file following a change in MXes" (p. 9)
- "In our latest snapshot, only 1 domain had this issue with the same provider for both, compared to 640 (3.4%) domains using different providers." (p. 9)
- RFC 8461's removal: "Publish a new policy with "none" mode and a small max_age (e.g., a day)" (p. 4); of the eight largest policy hosts, "In summary, none of the providers follow the best practices outlined in §2.6." (p. 10)
- "a total of 469 (19.6%) domains perform MTA-STS validation when sending to an MTA-STS-enabled domain" (p. 11); 714 (29.8%) validated DANE (p. 11)
- "Only 2 major providers send TLS reports currently: Google and Microsoft" (p. 14, footnote 13)
- "we observed that 2,064 (10%) misconfigured domains had their issue(s) resolved, even though this may have been independent of our notifications." (p. 9)

## Extended Hell(o), late 2022 to June 2023 (Blechschmidt and Stock, USENIX Security 2023) — note extended-hello-2023.md

Links: https://www.usenix.org/conference/usenixsecurity23/presentation/blechschmidt ; read: https://www.usenix.org/system/files/usenixsecurity23-blechschmidt.pdf (no open license; no copy kept)

- "Not a single email provider rejected delivery to receiving MTAs with self-signed certificates." (p. 4907)
- "Of the remaining 2,112,682 MXs, only 1,478,060 (70.0%) passed proper certificate validation." (p. 4907); hostname mismatch was the commonest failure, 467,818 of 600,047 MXs failing on it alone (p. 4907)
- "Notably, only 71,176 domains (serviced by 7,433 MXs) fulfill both of these requirements." (p. 4908): both the MX record and the TLSA record DNSSEC-signed, of 117,126 domains whose MXs matched their pins (p. 4908)
- "However, only 569 of these domains actually had a policy file hosted in that location." (p. 4905), of 6,948 domains with a `_mta-sts` record (p. 4905)
- "Notably, all three implemented TLSRPT [34] to report such errors; however, they all specified recipient addresses hosted on their own domain, which would also not be delivered given the MTA-STS misconfiguration." (p. 4905)
- "When these providers fetch a fresh policy that they have not yet cached, it is not immediately enforced" (p. 4904), of Gmail and mail.ru
- "The majority (199,514) of the domains contained too many inclusions (at most 10 DNS queries are allowed per SPF check), followed by 86,434 which had multiple DNS entries for SPF." (p. 4904), of 371,968 SPF permerrors (p. 4905)
- "However, 9,873 domains have syntax errors (mostly because they miss a p to specify the policy) and 4,804 have multiple DNS records configuring DMARC, which also renders the records ineffective." (p. 4905)
- "To summarize, we find that sender integrity can be attacked for users of up to 28 out of 47 services, even if the sender domain implements one security mechanism." (p. 4902)
- Two providers' DMARC "do not take the DMARC record of the organizational domain into account when producing a DMARC policy result." (p. 4902)

## Email delivery from the sender's side, 2020 to 2021 (Holzbauer, Ullrich, Lindorfer and Fiebig, USENIX ATC 2022) — note email-delivery-2022.md

Links: https://www.usenix.org/conference/atc22/presentation/holzbauer ; read: https://www.usenix.org/system/files/atc22-holzbauer.pdf (no open license; no copy kept)

- "only 138/436 (31.7%) of regular providers and 3/13 (23.1%) of large providers honor the TLSA record and refuse delivery" (p. 303)
- "For regular providers, 181/436 (41.5%) delivered emails to our first target. The remaining 255/436 (58.5%) of all providers conducted a thorough validation for DNSSEC." (p. 303)
- "Only 4/13 (30.8%) (IPv4) and 2/5 (40.0%) (IPv6) of providers validate DNSSEC." (p. 303), of the large providers
- The abstract instead says "we observe that less than half (41.5%) of all providers rely on DNSSEC validating resolvers, and encryption is mostly opportunistic, with 89.7% of providers accepting invalid certificates." (p. 295)
- "We find a 57.35% of participants in our study rely on DNSSEC-validating resolvers, mostly due to common public resolvers" (p. 304)
- "Just one of the regular providers is more strictly configured and rejects email delivery in the case of a certificate with a non-matching CD/DNS0 entry." (p. 303)
- "We configured a non-default TTL of 300 seconds for all entries in our DNS zones to minimize the impact of caching" (p. 297)
- "Microsoft announced support after our measurement period in Feb, 2022" (p. 297, footnote 2), of outbound DANE

## Lame delegations, 2011 to 2020 (Akiwate, Jonker, Sommese, Foster, Voelker, Savage and Claffy, IMC 2020) — note lame-delegations-2020.md

Links: https://doi.org/10.1145/3419394.3423623 ; read: https://ris.utwente.nl/ws/files/237707459/Akiwate2020unresolved.pdf (CC BY 4.0; copy kept as lame-delegations-2020.pdf)

- "We find that lame delegations are relatively common, roughly 14% of registered domains actively queried have at least one lame delegation and the clear majority of those have no working authoritative nameservers." (p. 281)
- "nearly 50% of the affected domains are lame delegated for less than a week" (p. 287), of nameservers that break for a while; "Some domains are lame for up to 3,000 days, nearly the timeframe of our data set." (p. 287)
- "Of these nameserver domains, 42,579 (88%) were available for purchase, placing nearly 75,000 domains at risk." (p. 288)
- "by purchasing just 10 of these domains (each under $10 per domain), anyone could have potentially become the authoritative nameserver for around 4,000 domains." (p. 288)
- "These results highlight the fact that DNS redundancy may obscure configuration issues, since the domain is often still resolvable even when misconfigured." (p. 291)
- "But from 5.5–11.4%, depending on the TLD, have inconsistent glue records." (p. 291)
- "Ironically, this engineered robustness poses a security threat, as domain operators rarely take notice of DNS configurations unless their domain stops resolving completely." (p. 293)
- "domain owners can proactively monitor their own domain configurations" (p. 293)

## Abstract only, not filed

- No peer-reviewed measurement of TLS-RPT reports themselves was found. The nearest evidence is the IMC 2025 paper's appendix (record counts, and that only Google and Microsoft send reports) and Extended Hell(o)'s three domains whose reports pointed at themselves.
- Tatang, Zettl and Holz, "A First Large-Scale Analysis on Usage of MTA-STS" (DIMVA 2021), is known here only from its citation in the IMC 2025 paper (221 domains with an MTA-STS record out of 1.7 million in 2019); not fetched and not filed.
