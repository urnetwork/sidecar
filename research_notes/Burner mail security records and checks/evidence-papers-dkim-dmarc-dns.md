# Evidence from the papers: DKIM keys, DMARC reporting, receiver validation, subdomains, dangling records and DNS caching

Quotes and numbers checked against each paper's PDF on 2026-12-08. Page numbers are as given in each factury note (`factury/research/papers/<note>.md`), which also says whether they are the printed or the PDF's own pages. Abstract-only items at the end were not checked against a PDF and are not filed.

## DKIM deployment (Wang et al., USENIX Security 2022) — note dkim-deployment-2022.md

Links: https://www.usenix.org/conference/usenixsecurity22/presentation/wang-chuhan ; read: https://www.usenix.org/system/files/sec22-wang-chuhan.pdf (USENIX open access, no open license; printed proceedings pages 1185 to 1201)

- "Our measurement results show that 28.1% of Alexa Top 1 million domains have enabled DKIM, of which 2.9% are misconfigured." (p. 1185)
- "within Alexa Top 1 million domains, we find 8,147 deployment records that can not be validated due to missing or incorrect DKIM records, accounting for 2.9% of all DKIM-enabled domains." (p. 1186)
- "66.9% of DKIM-enabled domains adopt shared DKIM keys, and 84% use weak DKIM keys. Besides, 8.4% of domains have not rotated DKIM keys in the past five years." (p. 1186). Table 8 and its text give 312,852 domains (8.6%) with a key at least five years old (p. 1192).
- Table 7: abnormal `p=` 3,292 (missing 619, empty 172, key errors 2,553); invalid tags 1,967; multiple DKIM records for one selector 2,522; RSA-SHA256 unsupported 550; others 504 (p. 1191)
- "mail.ru will regard such a signature as valid as long as one of the multiple DKIM records is valid. Outlook and Yahoo! will consider a signature with multiple DKIM records invalid." (p. 1191)
- "Zoho.com removed the “l=” tag and used a new selector to sign its outgoing email, it forgot to remove the old DKIM public key from DNS records, which means old emails with “l=” tag can still pass DKIM validation." (p. 1193)
- "Our research shows 84% of 3,627,871 domains still use DKIM keys that are less or equal to 1024 bits, while 5,399 domains use the DKIM keys that are even less than 512 bits." (p. 1194). Table 10: 2,048 bits 16.0%; 1,024 bits 82.9%; between 512 and 1,024 bits 0.8%; 512 bits or fewer 0.2% (p. 1194)
- "We found only 47549 (2.2%) domains are found to be protected" by oversigning; 47,334 oversign From and 603 Reply-To (pp. 1195 to 1196)
- "6,860 (0.3%) domains still use “l=” tags in DKIM signatures, of which 1,273 domains are within Alexa top 1 million domains." and "We find 1,451,956 (65.9%) domains still use rsa-sha1 to generate DKIM signatures" (p. 1196)
- "Email senders should stop using a public key to generate DKIM signatures two months before the expiration time to ensure that the historical DKIM signature can be verified." (p. 1197)

## DMARC reporting (Ashiq, Li, Fiebig and Chung, USENIX Security 2023) — note dmarc-reporting-2023.md

Links: https://www.usenix.org/conference/usenixsecurity23/presentation/ashiq ; read: https://www.usenix.org/system/files/usenixsecurity23-ashiq.pdf (USENIX open access, no open license; printed proceedings pages 4123 to 4137)

- "we find that 49% of domains that use DMARC records use reporting features to receive the report, 70% of which are configured to forward the report to external domains. However, 26% of them are misconfigured" (p. 4124)
- "out of 2M DMARC records that have external domains, we find that 520K (26%) of them do not have the authorization DMARC records by getting NXDOMAIN or the responses that do not have the tag "v=DMARC1"." ... "10% of domains that forward their DMARC reports to external domains do not have the matched authorization DMARC records." (p. 4128)
- "As of January 8, 2023, only 7 domains receive 43% of DMARC reports on behalf of domain owners." (p. 4127)
- "We find that Google, Yahoo, QQ, and Gmail, and OpenDMARC do not implement EDV" ... "Amazon, Fastmail, 163, and Rspamd implements EDV correctly while only Fastmail implements the EDV overriding." (p. 4130)
- "We find that all email hosting providers do not respect the ri value; each provider manages their own clock to send reports simultaneously" (p. 4130)
- Table 3: of 7 hosts and 2 tools, only OpenDMARC supports `ruf` (p. 4131). Table 4: only 2 of the hosts send TLS-RPT (p. 4131).
- "OpenDMARC restricts DNS records to a maximum of 255 characters." (p. 4131, footnote 6)
- "unlike the DMARC Reporting, TLS-RPT does NOT have any destination verification mechanism" (p. 4126)
- "Google, Yahoo, and QQ are susceptible to this attack and their amplification factors are 950×, 1150×, and 900× respectively with M = 50." (p. 4131); with TLS-RPT, 1,460× (pp. 4123, 4132)
- "Without EDV, DMARC report senders can be easily misused as a reflector. Thus, they must implement EDV correctly even though the current DMARC specification currently does not mandate it." (p. 4136)

## Measuring Email Sender Validation in the Wild (Deccio et al., CoNEXT 2021) — note sender-validation-2021.md

Links: https://doi.org/10.1145/3485983.3494868 ; read: https://casey.byu.edu/papers/2021_conext_spf_validation.pdf (ACM author copy, "Not for redistribution"; PDF pages)

- "Of the 26,695 domains to which email was issued, 22,703 (85%) were found to be SPF-validating" ... "21,814 (82%) domains were found to be DKIM-validating, and 14,436 (54%) were found to be DMARC-validating." (p. 7)
- "Nearly one quarter of the domains (24%) appear to be in “trial” mode with SPF and DKIM—that is, they are willing to validate the sender with both technologies but not enforce the validity with DMARC." (p. 7)
- "Encouragingly 13 of 19 (68%) mail providers performed SPF, DKIM, and DMARC validation, up from 23% in the 2015 study" (p. 8)
- "for nearly 1 in 5 domains in NotifyEmail, SPF validation occured only after email delivery." (p. 9)
- "of the 1,473 MTAs that performed SPF validation for this policy, only 73 (5.0%) looked up the TXT record associated with the policy for the HELO domain. Every one of those MTAs proceeded to look up the policy for the MAIL domain" (p. 11)
- "336 (61%) halted their analysis before 10 DNS queries were issued. However, 154 (28%) MTAs executed all 46 DNS queries, with SPF validation taking more than 36 seconds!" (p. 11)
- "Of the 1,229 MTAs validating this policy, 1,193 (97%) exceeded the recommended two void lookups" (p. 11)
- Two SPF records at one name: 1,058 of 1,368 (77%) followed neither; "However, in 310 (23%) cases, MTAs followed one of the policies." (p. 11)
- "Of the 1,370 MTAs that performed SPF validation with this test, only 675 (49%) were able to retrieve the policy over IPv6." (p. 11)
- "1,432 MTAs were tested, and of those, 1,392 (97%) performed DNS lookups serially." (p. 10)

## From Defensive Registration to Subdomain Protection (Maroofi, Korczyński and Duda, TMA 2020) — note subdomain-protection-2020.md

Links: https://dl.ifip.org/db/conf/tma/tma2020/index.html ; read: https://dl.ifip.org/db/conf/tma/tma2020/tma2020-camera-paper54.pdf (© 2020 IFIP, no open license; PDF pages)

- "for top 500 domains of 139 countries, the adoption rate of SPF and DMARC rules are 65.9% and 34.3%, respectively. For banking websites, we obtain almost the same results (64.9% and 35.9%)" (p. 1)
- "If a subdomain does not exist, the result of the DNS query for the TXT record returns a name error (NXDOMAIN). Thus, the check_host function returns the None result" (p. 4)
- "76.1% of the subdomains related to the domains in the TOP500 list and 70% of the subdomains related to banking websites do not have SPF records at all" (p. 6)
- Of those with DMARC, 60% (top sites) and 53.8% (banks) had `p=none` (p. 5)
- "it is possible to send emails with forged sender address using subdomains with no SPF record for as many as approximately 87% of TOP500 and banking domains." (p. 6)
- Permerror causes: "syntax problem in the published SPF rule (approximately 5,400 records), ii) exceeding the number of DNS lookups because of too many recursive include mechanisms [4] (1,131 records), and iii) published more than one valid SPF records (640 samples)." (p. 7)
- "from now on, Outlook (as well as Yahoo) also accepts spoofed emails from other IP addresses that spoof the domain name." (p. 7)
- "In the first 5 days after sending notifications, we repeated our scans and found that 160 domain owners remediated the problem" (p. 7)

## All Your DNS Records Point to Us (Liu, Hao and Wang, CCS 2016) — note dangling-dns-2016.md

Links: https://doi.org/10.1145/2976749.2978387 ; read: https://www.eecis.udel.edu/~hnw/paper/ccs16a.pdf (ACM copyright, personal and classroom use; PDF pages)

- "In total, we ﬁnd 791 Dares and 5,982 potential Dares in the wild." (p. 6)
- "we identify Dares for 277 distinct domains in Alexa’s top 10,000, 52 in edu zone and 6 in gov zone." (p. 7)
- "only four instances of Dare-NS are found in our measurement" (p. 7)
- "all Dares have a large exploitable window, ranging from three months to seven years, with over 90% being vulnerable for more than one year." (p. 9)
- "It costs less than $12 for most domains." (p. 9)
- "by exploiting a Dare, an adversary will instead be able to not only send but also receive emails." (p. 10)
- "we propose breaking the resolution chain of the dangling CNAME records by adopting a safer isolated name space for each user of a service." and "aDNS servers should periodically check the expiration of domains to which DNS records point." (p. 2)

## Cache Me If You Can (Moura, Heidemann, Schmidt and Hardaker, IMC 2019) — note dns-ttl-2019.md

Links: https://doi.org/10.1145/3355369.3355568 ; read: https://ant.isi.edu/%7ejohnh/PAPERS/Moura19b.pdf (ACM copyright, personal and classroom use; PDF pages)

- "We conclude that most resolvers are child-centric" ... "Roughly 10% of resolvers appear to be parent-centric, following the 2-day TTL of the root zone" (p. 4)
- "About 15% of all answers, many using Google public DNS, have TTLs of 21,599 s, suggesting TTL capping." (p. 4)
- "We see that most resolvers trust their cache up to the 1-hour TTL." (p. 6)
- "We see that 305-390 VPs (about 2.25% of the total) continue with the old resolver, a phenomena known as “sticky resolvers”" (p. 6)
- "out of 161 DNS responses received by our client, 13 contained answers which were from the original server after the expired TTLs." (p. 7)
- "TTLs show a large variation in values, from 1 minute to 48 hours, for all lists and record types." (p. 8)
- "the traffic to authoritative servers is reduced by about 77% with the long TTL" (p. 11)
- "For general zone owners, we recommend longer TTLs: at least one hour, and ideally 4, 8, or 24 hours." (p. 12)
- "operators should either configure both in-zone and glue TTLs identically, or recognize some users will use one or the other." (p. 13)

## The Fragility of DNS-Based Security Under Imperfect DNS Operation (Hager and Petrlic, MADWeb 2026) — note dns-fragility-email-auth-2026.md

Links: https://dx.doi.org/10.14722/madweb.2026.23041 ; read: https://www.ndss-symposium.org/wp-content/uploads/madweb2026-41.pdf (no open license stated; PDF pages)

- "Over the course of four months, we sent 109,649 identical emails from the 6 different domains" (p. 3)
- "an RSA DKIM key with a size of 2048 bit yields an error rate of 8-9 % for AWS Route 53 while only 0.1-0.2 % for Cloudflare." (p. 4)
- "For a 2048 bit RSA DKIM key, the public key in the DNS needs 410 bytes of payload. This payload fits into 512 byte DNS responses from Cloudflare but not into DNS responses from AWS Route 53" (p. 4)
- "The situation is even worse for DKIM RSA 4096 bit keys. Both AWS Route 53 and Cloudflare yield a 11-13 % error rate for such emails." (p. 4)
- "adobe.com has 69 TXT records; whereby 67 of them are used for domain verification" (p. 5)
- "We found that the number of SPF temp errors suddenly doubled from that month on when we added the entries." (p. 5)
- "If both, an Ed25519-SHA256 signature and an RSA signature as fallback are used, Microsoft sends a DMARC report without any information about DKIM" (p. 6)
- An Ed25519-only signature: "both Exchange Online and Google Mail as the receiving MTAs will reject the emails due to a “DKIM fail: syntax error” in all cases." (p. 7)

## Abstract-only items (not checked against a PDF, not filed)

- Maroofi, Korczyński, Hölzel and Duda, "Adoption of Email Anti-Spoofing Schemes: A Large Scale Analysis", IEEE Transactions on Network and Service Management 18(3), pages 3184 to 3196, 2021, https://doi.org/10.1109/TNSM.2021.3065422. Closed access: HAL holds only a notice and OpenAlex lists no open copy. Its abstract, as quoted in search results, describes scans of 236 million domains plus high-profile domains in 139 countries for SPF and DMARC. The TMA 2020 paper by the same group was filed in its place.
- A developer's 2024 analysis on dmarcchecker.app (https://dmarcchecker.app/articles/spf-dkim-dmarc-adoption-2024 and https://dmarcchecker.app/articles/crack-512-bit-dkim-rsa-key), as reported by the .nl registry on 19 February 2025 (https://www.sidn.nl/en/news-and-blogs/outdated-dkim-keys-are-easy-to-crack): "Of the 476,617 DKIM records he found, no fewer than 1,726 had DKIM keys shorter than 1,024 bits". A 512-bit key was factored on a cheap cloud server in "less than 4 days". It is not peer-reviewed and not filed; we read the registry's article, not the analysis itself.
