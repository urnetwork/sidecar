# Evidence for question 2: mailbox-provider sender requirements

Fetched 2026-12-08. Gmail's two pages were fetched with curl and their text checked line by line ([exact]). Yahoo's and Microsoft's pages were read through the fetch tool, which quotes them ([extract]); none of the three gives a last-updated date. Vendor blogs were used only to find the primary pages.

## Gmail: Email sender guidelines

Link: https://support.google.com/a/answer/81126?hl=en [exact]

- All senders: "Starting February 1, 2024, all email senders who send email to Gmail accounts must meet the requirements in this section." "Set up SPF or DKIM email authentication for your sending domains." "Ensure that sending domains or IPs have valid forward and reverse DNS records, also referred to as PTR records." "Use a TLS connection for transmitting email." "Keep spam rates reported in Postmaster Tools below 0.3%." "Format messages according to the Internet Message Format standard, RFC 5322." "Don't impersonate Gmail From: headers."
- 5,000 or more a day: "Set up SPF and DKIM email authentication for your domain." "Set up DMARC email authentication for your sending domain. Your DMARC enforcement policy can be set to none." "For direct email, the domain in the sender's From: header must be aligned with either the SPF domain or the DKIM domain." "Marketing messages and subscribed messages must support one-click unsubscribe, and include a clearly visible unsubscribe link in the message body."
- Keys: "Sending to personal Gmail accounts requires a DKIM key of 1024 bits or longer. For security reasons, we recommend using a 2048-bit key if your domain provider supports this."
- PTR: "The sending IP address must match the IP address of the hostname specified in the Pointer (PTR) record." "The same hostname must also have an A (for IPv4) or AAAA (for IPv6) record that resolves to the same public IP address used by the sending server."
- Shared addresses: "The activity of any senders using a shared IP address affects the reputation of all senders for that shared IP address."
- Forwarding: "If you regularly forward email or manage a forwarding service, help ensure forwarded messages are authenticated by following our Best practices for forwarding email to Gmail." The page no longer names ARC.

## Gmail: Email sender guidelines FAQ

Link: https://support.google.com/a/answer/14229414?hl=en [exact]

- "Starting November 2025, Gmail is ramping up its enforcement on non-compliant traffic. Messages that fail to meet the email sender requirements will experience disruptions, including temporary and permanent rejections."
- "A bulk sender is any email sender that sends close to 5,000 messages or more to personal Gmail accounts within a 24-hour period. Messages sent from the same primary domain count toward the 5,000 limit."
- "every day you send 2,500 messages from solarmora.com and 2,500 messages from promotions.solarmora.com to personal Gmail accounts. You're considered a bulk sender because all 5,000 messages were sent from the same primary domain: solarmora.com."
- "Senders who meet the above criteria at least once are permanently considered bulk senders." "Bulk sender status doesn't have an expiration date."
- "A new domain is defined as any domain that hasn't sent more than 5,000 emails a day to personal Gmail accounts since January 1, 2024. While all bulk sending domains must comply with the requirements, the enforcement progression for new domains will be on an accelerated timetable."
- "DMARC alignment isn't required for forwarded or mailing list messages, which are sometimes referred to as indirect messages".
- Error texts (via the fetch tool, [extract]): 4.7.27 "Your email has been rate limited because SPF authentication didn't pass for this message"; 5.7.27 "This message was blocked because it didn't pass SPF authentication."

## Gmail: Best practices for forwarding email to Gmail

Link: https://support.google.com/a/answer/175365?hl=en [extract]

- "Change the envelope sender to reference your forwarding domain." "Avoid changing the body and message headers protected by DKIM." The page does not name ARC or SRS.

## Gmail: Postmaster Tools compliance dashboard

Links: https://support.google.com/mail/answer/14668346 ; https://support.google.com/mail/answer/14289100 [extract, from search snippets of Google's pages]

- "The Compliance Status Dashboard provides compliance information for the sender requirements in our email sender guidelines." Changes "can take up to 7 days" to show, and the status covers primary domains only, not subdomains.

## Yahoo: Sender Best Practices

Link: https://senders.yahooinc.com/best-practices/ [extract]

- All senders: "Implement SPF or DKIM at a minimum"; "Keep your spam rate below 0.3%"; "Have a valid forward and reverse DNS record for your sending IPs"; "Comply with RFCs 5321 and 5322".
- Bulk senders: "Implement both SPF & DKIM"; "Publish a valid DMARC policy with at least p=none - DMARC must pass"; "Relaxed alignment is acceptable"; a "rua" tag "is strongly recommended"; one-click unsubscribe, "The Post (RFC 8058) method is highly recommended"; "Honor unsubscribes within 2 days".
- Recommendations: "Authenticate every email with DKIM ... with a minimum 1024-bit key length"; "If you forward emails, implement ARC (Authenticated Received Chain)."; "Publish valid, meaningful, non-generic reverse DNS (PTR) records for all of your sending IPs."
- Dates: "Beginning in February 2024, enforcement of the following sending standards will take effect." The page does not mention TLS.

## Microsoft: Outlook.com high-volume sender requirements

Links: https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730 ; https://support.microsoft.com/en-us/outlook/fix-ndr-error-550-5-7-515-in-outlook-com [extract]

- Scope: "hotmail.com live.com and outlook.com consumer domain addresses"; domains sending more than 5,000 emails per day.
- SPF "Must Pass for the sending domain"; DKIM "Must Pass"; DMARC "At least p=none and align with either SPF or DKIM (preferably both)."
- Dates: announced 2 April 2025; from 5 May 2025 non-compliant mail went to Junk, with rejection to follow. The support page now says non-compliant mail is rejected: "Access denied, sending domain <domain> does not meet the required authentication level." (550 5.7.515), and "Both SPF and DKIM checks must pass." It gives no date for the switch to rejection.

## Transport security at the large providers

- Gmail sends under MTA-STS: Google's page "Increase email security with MTA-STS and TLS reporting" (https://support.google.com/a/answer/9261504?hl=en) says Gmail messages "comply with MTA-STS when sent to external servers with an MTA-STS policy in enforced mode" [extract, search snippet]. No Google statement on DANE was found; one secondary source (the Arch wiki) says Gmail does not use DANE.
- Microsoft Exchange Online validates DANE outbound since 2022 ("Releasing Outbound SMTP DANE with DNSSEC", https://techcommunity.microsoft.com/blog/exchange/releasing-outbound-smtp-dane-with-dnssec/3100920), announced general availability of inbound DANE with DNSSEC on 28 October 2024, and from late February 2026 lets admins set DANE and MTA-STS modes on outbound connectors (Opportunistic by default) ("Announcing SMTP DANE & MTA-STS connector modes in Exchange Online", https://techcommunity.microsoft.com/blog/exchange/announcing-smtp-dane--mta-sts-connector-modes-in-exchange-online/4501005) [extract, search snippets].

## Could not confirm

- The date Outlook.com moved from Junk to rejection.
- Any 2026 change to the Gmail, Yahoo or Microsoft rules beyond Gmail's November 2025 ramp-up. Searches on 2026-12-08 found none; Apple publishes no comparable rules.
- How Gmail defines a "primary domain". Its example treats a subdomain as part of its parent, which matches an organizational domain found through the Public Suffix List.
