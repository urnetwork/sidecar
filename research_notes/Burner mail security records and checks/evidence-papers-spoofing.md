# Evidence from the papers: spoofing, SPF misconfiguration and forwarding

Quotes and numbers checked against each paper's PDF on 2026-12-08. Page numbers are as given in each factury note (`factury/research/papers/<note>.md`), which also says whether they are printed proceedings pages or the PDF's own pages. Quotes are exact apart from rejoined hyphenation and straightened quotation marks.

## End-to-End Measurements of Email Spoofing Attacks (Hu and Wang, USENIX Security 2018) — note spoofing-end-to-end-2018.md

Links: https://www.usenix.org/conference/usenixsecurity18/presentation/hu ; read: https://www.usenix.org/system/files/conference/usenixsecurity18/sec18-hu.pdf (no open license; proceedings pages)

- Alexa top 1 million, January 2018 (Table 1): valid SPF 448,741 (44.9%); valid DMARC 50,619 (5.1%); DMARC `p=reject` 6,016 (0.6%), `quarantine` 5,044 (0.5%), `none` 39,559 (4.0%); SPF hard fail 125,245 (12.5%) (p. 1098)
- "Another common error is to have multiple records for SPF (or DMARC), which is equivalent to 'no record' according to RFC7489" (p. 1098)
- 35 providers: 16 full authentication (SPF, DKIM and DMARC), 15 SPF or DKIM but no DMARC, 4 no authentication (p. 1100)
- "34 out of the 35 email services allowed at least one forged email to arrive the inbox. The only exception is Hotmail which blocked all the forged emails. 33 out of 35 services allowed at least one phishing email to get into the inbox." (p. 1101)
- Inbox rate by the spoofed domain's protection: no records 60.5%, relaxed policy 47.3%, "a 'strict' reject policy is the most difficult to spoof (inbox rate of 28.4%)" (p. 1102)
- "certain email providers would consider the DMARC policy as a 'suggested action', but do not always enforce the policy" (p. 1102)
- "Only 9 of 35 providers have implemented some security indicators: 8 providers have security indicators on their web interface (e.g., Gmail) and only 4 providers (e.g., Naver) have the security indicators consistently for the mobile apps." (p. 1096)
- User study (N = 488): click-through 48.9% without a security indicator, 37.2% with one (p. 1096)

## Composition Kills (Chen, Paxson and Jiang, USENIX Security 2020) — note composition-kills-2020.md

Links: https://www.usenix.org/conference/usenixsecurity20/presentation/chen-jianjun ; read: https://www.usenix.org/system/files/sec20-chen-jianjun.pdf (no open license; proceedings pages)

- "we discovered 18 types of evasion exploits and tested them against 10 popular email providers and 19 email clients— all of which proved vulnerable to various attacks" (p. 2183)
- "6 of the email providers were affected by intra-server attacks, and all proved vulnerable to UI-mismatch and ambiguous-replay attacks" (p. 2184)
- Non-existent subdomain in MAIL FROM: "Some SPF implementations (e.g., Python-postfix-policyd-spf) will then only verify the HELO identifier, forwarding a 'pass' result because the HELO domain is under the attacker's control. Some DMARC implementations (e.g., OpenDMARC), however, still use the MAIL FROM domain to perform the alignment test" (p. 2187)
- "19 out of 29 tested implementations (including 5 email providers and 14 MUAs) do not in fact follow the specification and reject such messages [with multiple From headers]. All 5 email providers use the first From header for DMARC checking." (p. 2189)
- "Among the 10 email providers we tested, Zoho.com includes the vulnerable 'l=' tag for its outgoing messages." (p. 2193)
- Oversigning (`h=from:from`): "Among the 10 email providers we tested, only Yahoo.com adopts this solution." (p. 2195)
- Third-party sending services: "none of them adequately validate From headers in messages ... Fortunately, all of them validate MAIL FROM and DKIM-Signature domains strictly" (p. 2196)

## Weak Links in Authentication Chains (Shen et al., USENIX Security 2021) — note weak-links-2021.md

Links: https://www.usenix.org/conference/usenixsecurity21/presentation/shen-kaiwen ; read: https://www.usenix.org/system/files/sec21-shen-kaiwen.pdf (no open license; proceedings pages)

- "We found 14 email spoofing attacks capable of bypassing SPF, DKIM, DMARC and user-interface protections." Tested 30 services and 23 clients; all vulnerable to some attack (pp. 3201 to 3202)
- Subdomain attack (A8): "Experimental results show that 13 email services are vulnerable to such attacks. Only one email service (Mail.ru) deploys a wildcard DNS entry for the SPF record in our experiments." (p. 3210)
- "By default, the DMARC policy set for an organizational domain should apply to any sub-domains ... However, the experimental results show that our attack is still effective, even if the receiver's MTA conducted a DMARC check." (p. 3210)
- Unauthorized forwarding (A9): "Among our experimental targets, 12 email services have such vulnerabilities. 7 email services do not provide the email forwarding feature." (p. 3210)
- ARC (A11): "Only three email services (i.e., Gmail, Office 365, and Zoho) deploy the ARC protocol in our experiments"; Office 365 "passes the wrong verification results of SPF, DKIM, and DMARC in the AAR header. This would break the ARC trust chain" (p. 3210)
- Forwarders "should not add DKIM signatures to emails that have never passed DKIM verification" (p. 3214)
- "only 12 vendors implement sender inconsistency checks" (p. 3213)

## Lazy Gatekeepers (Czybik, Horlboge and Rieck, IMC 2023) — note lazy-gatekeepers-2502.08240.md

Links: https://doi.org/10.1145/3618257.3624827 ; read: https://arxiv.org/pdf/2502.08240v1 (CC BY-SA 4.0; preprint PDF pages)

- "2.9 % of the SPF records have errors, undefined content or ineffective rules ... 34.7 % of the domains allow emails to be sent from over 100 000 IP addresses" (p. 1)
- SPF on 56.5% of 12.8 million domains, 60.2% of the top 1 million and "79.3 % for domains with MX record"; DMARC 22.6% of the top 1 million, 13.6% of all (pp. 1, 5)
- Error counts (Figure 2, of 211,018): record not found 90,697; too many DNS lookups 49,421; syntax errors 38,296; include loops 19,356; invalid IP 7,882; too many void lookups 5,308; redirect loops 58 (p. 5)
- "there are 2 408 included SPF records exceeding the DNS lookup limit directly, affecting 85 915 domains. 68 347 (79.6 %) of them are from bluehost.com" (p. 6)
- Syntax errors are "the third-largest error group" at 18.15%: `ipv4` for `ip4` 4,216; `ip` 2,946; whitespace after the colon 6,344; more than one `v=spf1` 5,847; concatenation with a verification string 2,699 (p. 6)
- "53.1 % of the domains without an MX but an SPF record have SPF configurations containing v=spf1 -all (202 198) or v=spf1 ~all (1 143)" (p. 5)
- "For 5.9 % (427 767) of the domains, the SPF configuration is missing a restrictive all policy" (p. 7)
- Notification: 6,931 of 211,018 errors fixed two weeks after 111,951 emails (3.3%); lookup-limit errors fell only 1.60%, as they "depend on the inclusion of external providers" (p. 7)
- "we are able to send emails with valid SPF entries from 26 095 domains, simply by renting web hosting space for about 30 Euro" (p. 10)
- "We therefore recommend validating SPF records with a tool to check for errors and undefined parts." (p. 11)

## SPF Beyond the Standard (Ashiq, Li, Fiebig and Chung, USENIX Security 2024) — note spf-beyond-the-standard-2024.md

Links: https://www.usenix.org/conference/usenixsecurity24/presentation/ashiq ; read: https://www.usenix.org/system/files/usenixsecurity24-ashiq.pdf (no open license; proceedings pages)

- "although syntactical errors are uncommon (0.4%), evaluation-phase challenges are prevalent (7.7%), leading to potential disruptions in email delivery" (p. 3081)
- "we find 690,554 domains (1.2%) with incorrectly configured mechanisms that are unresolvable ... 3,584,014 (6.5%) domains require more than 10 DNS lookups" (p. 3085; Table 3 prints 3,548,014)
- "99.8% utilize included SPF records where at least one of the included domains has a different organizational domain than the base domain" (p. 3085)
- Table 3: multiple SPF records 82,606 (0.15%); include target with no TXT record 85,140 (0.16%); `mx` target with no MX 324,524 (0.6%); `a` target with no address 280,890 (0.5%) (p. 3086)
- "2,983,114 (83.7%) of them reference just two SPF records ... each of their customers requiring 10 and 13 lookups, respectively" (p. 3086)
- "20,124 (81.0%) of these domains are burdened with superfluous SPF records" (p. 3087); "16,884 (83.9%) stem from obsolete SPF entries that have not been removed following the migration of mail servers" (p. 3088)
- Flattening: "59.3% of them have neglected to revise their SPF records, despite the fact that the SPF records of the hosting provider itself have been updated" (p. 3088)
- "195 SMTP servers queried for all 50 include in our SPF record; this strongly suggests that some SMTP servers use SPF validators that do not have any total lookup limit" (p. 3090)
- "Domain owners and email operators should make use of subdomains for (e.g., newsletter) sending or other tasks delegated to an external email service provider to avoid the 'too many lookups' issue." (p. 3094)

## BreakSPF (Wang et al., NDSS 2024) — note breakspf-2024.md

Links: https://dx.doi.org/10.14722/ndss.2024.23113 ; read: https://www.ndss-symposium.org/wp-content/uploads/2024-113-paper.pdf (no open license; the paper's own pages)

- "We uncover that 23,916 domains are vulnerable to BreakSPF attacks, including 23 domains that rank within the top 1,000 most popular domains." (p. 1)
- "a single IP address can be used to send spoofing emails on behalf of more than 10,000 domain names" (p. 12)
- "8.4% of SPF records suffer from grammar errors"; too many DNS lookups "constituting 63% of all identified grammar errors" (p. 7)
- Table II (51,076 domains with errors): too many lookups 32,254 (63.15%); double SPF records 15,700 (30.74%); format errors 2,838; spelling errors 986; `all` with `redirect` 612 (p. 8)
- "51.7% of domains have SPF records that include more than 65,536 (2^16) IP addresses" (p. 8)
- IPs cost "less than $0.01" each on average (p. 8)
- "It is important for email service providers to monitor their SPF records regularly to prevent BreakSPF attacks" (p. 15)
- "administrators can periodically check DMARC reports to detect if there exist emails sent from uncommonly used IP addresses" (p. 15)

## Forward Pass (Liu et al., IEEE EuroS&P 2023) — note forward-pass-2302.07287.md

Links: https://doi.org/10.1109/EuroSP57164.2023.00030 ; read: https://arxiv.org/pdf/2302.07287v2 (CC BY 4.0; arXiv PDF pages)

- Remailing fails DMARC without DKIM, and "This incompatibility has led to the common adoption of weaker DMARC policies, such as NONE and QUARANTINE instead of REJECT" (p. 5)
- On envelope rewriting: "email providers do not strictly follow this scheme and the exact email address after rewriting varies by implementation" (p. 5, footnote 5)
- "roughly two-thirds of the Alexa Top 1M domains employing such a policy [none] (as of May 2020)" (p. 6)
- Quarantine instead of reject: "five email providers (Outlook, Fastmail, GMX, Inbox.lv and Pobox) adopt this approach" (p. 7)
- "ten email providers (Outlook, Fastmail, iCloud, Freemail, GoDaddy, Hushmail, Mail2World, Onet, Pobox, and Runbox) allow open forwarding" (p. 8)
- "over 12% of the Alexa 100K most popular domains are vulnerable as a result (and almost 8% of the top 1M domains)"; 32% of US .gov domains (p. 9)
- Mitigation: "block spoofed email messages from being forwarded, or enforce that a forwarder can only forward to accounts under their control by requiring explicit confirmation"; providers "should enforce a domain's DMARC REJECT policy when specified, rather than substituting a weaker policy" (p. 13)
- "Five email providers (Gmail, Outlook, Zoho, Fastmail, and Pobox) and two mailing list services (Google Groups and Mailman) implement ARC validation" (p. 17)

## The Evolution of DNS-based Email Authentication (Tatang, Zettl and Holz, RAID 2021) — note email-auth-evolution-2021.md

Links: https://doi.org/10.1145/3471621.3471842 ; read: the publisher's PDF via Ruhr University Bochum's CASA site (CC BY 4.0; proceedings pages)

- Alexa, May 2020 (Table 2): 578,713 SPF records; invalid 75,403 (13.0%): too many DNS lookups 34,800 (6.0%), multiple SPF records 18,279 (3.2%), no valid SPF record for an included domain 10,347 (1.8%) (p. 359)
- "Almost half of the invalid domains belong to this category [too many lookups]. Another widespread issue with about 24% of the invalid records was the implementation of multiple records." (p. 359)
- "a small number of domains trusts a variety of IP addresses from up to 9,000 different ASes" (p. 360)
- "DMARC is only used by up to 11.5% of all examined domains"; May 2020 policies: none 78,591 (67.9%), quarantine 18,263 (15.8%), reject 17,852 (15.4%) (p. 361)
- "only 20% of US federal domains had implemented DMARC, compared to 74% at the time the directive came into force" (p. 361)
- DKIM: "a total of 29,308 keys were invalid and 211,215 were withdrawn. Withdrawn keys contain an empty public key"; "more than 99% of the keys have either a key length of 1,024 (693,245 times) or 2,048 bits (59,910 times)" (p. 362)
- "we detected 4,312 weak keys with a key length of 384 bits (66 times) or 786 [768] bits (4,246 times), and 2,302 duplicated keys which were used by 654,089 domains in total" (p. 355)
- "Only 30,425 (about 3%) domains use DMARC, SPF, and DKIM together." (p. 364)

## Neither Snow Nor Rain Nor MITM (Durumeric et al., IMC 2015) — note neither-snow-nor-rain-2015.md

Links: https://doi.org/10.1145/2815675.2815695 ; read: https://conferences2.sigcomm.org/imc/2015/papers/p27.pdf (ACM personal-use notice; proceedings pages)

- "Gmail was able to validate 94% of inbound messages using a combination of DKIM (83%) and SPF (92%). However, among the Alexa Top Million mail servers, only 47% deploy SPF policies and only 1% provide a DMARC policy" (p. 27)
- "When mail servers specify SPF policies, 29% are overly broad (covering tens of thousands of addresses.)" (p. 27)
- "133,490 domains (60.9%) specify SPF CIDR ranges larger than a /24, 99,698 (29.2%) specify CIDR ranges larger than or equal to a /16, and 1,333 (0.4%) specify more than a /8" (p. 35)
- "Of the domains that deploy SPF, 21.7% adopt hard-failure policies ... Another 58.0% adopt soft-failure policies" (p. 35)
- "only 26.1% of all inbound Gmail messages come from domains with a published DMARC policy. This discrepancy limits the effectiveness of DKIM" (p. 36)
- "Of the signed messages, 6.14% failed to validate due to weak cryptographic keys, revoked keys, or protocol errors" (p. 36)
- Mailing-list modification "prevents large mail providers from publishing a DMARC reject policy. When Yahoo deployed a reject policy in 2014, it resulted in a heavy number of complaints and service malfunctions" (p. 37)

## Revisiting Email Forwarding Security under ARC (Wang and Wang, WWW 2022) — note arc-forwarding-2022.md

Links: https://doi.org/10.1145/3485447.3512228 ; read: https://par.nsf.gov/servlets/purl/10327874 (ACM rights notice; PDF pages)

- November 2020: of 407,357 messages, "360,542 (88.5%) emails contain DKIM keys and only 94,633 (23.2%) emails contain ARC keys ... only 7 unique keys for ARC" (p. 4)
- "For free services, only Outlook, Gmail, and Zoho support both ARC validation and sealing during forwarding. Note that Gmail does not support ARC sealing when sending out emails." (p. 4)
- "Gmail is the only service that seals with the DKIM signature header in AMS." (p. 6)
- "ARC results should only be used to audit a failed DMARC for trusted forwarders (e.g., a mailing list on the receivers' allowlist, a high reputation forwarding service)" (p. 6)
- Firefox Relay: "regardless of the target domain's DMARC policies, all spoofing emails enter Gmail's inbox without raising any warnings" (p. 7)
- Advice for relays: "(1) iCloud/Firefox relay should perform their own authentication and drop emails with failed DMARC (when sender policy="reject"). (2) The relay should perform ARC validation and sealing to maintain the integrity of the ARC chain. (3) By default, the relay should not modify the original email" (p. 7)
- "for security-sensitive domains, we recommend always using DKIM and setting DMARC policy to "reject"" (p. 8)

## Abstract only, not filed

- None. All ten papers above were read in full PDF.
