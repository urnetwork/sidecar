//go:build !sidecar_http && !ios_extension

// §14.6's two DKIM signatures over a SmtpWireMessage, after the preamble's OK. Both are rsa-sha256,
// relaxed/relaxed, with no l= and x= 7 days after t=, and neither covers the other:
//
//   - the fixed signature covers only from:date:message-id:x-ur-ref:feedback-id, so it survives a
//     report that masks recipients (§14.8), and its first line opens with SPEC.md Z5.5's constant
//     prefix, h= ahead of d= and s=, which is how the circuit finds it. SPEC.md's order wins over the
//     plan's, which put d= and s= first. That line ends the header block's head, after the issued
//     fields, From, Message-ID and a BULK message's List-Unsubscribe-Post, so its d= and s= lie in the
//     first header record with them (DESIGN-DETAILS 3.2.3);
//   - the full signature follows it, d= and s= first, and covers the fields §14.6 lists that the
//     message holds and the issued ones, with From oversigned, so a From added later breaks it.
//
// Each field is folded in one fixed way, and every value in it but bh= is of a fixed length, s= once the
// selector is pinned, so the octets differ from SignedByteCount's placeholder rendering only in value,
// never in length. The issued
// X-UR-Ref and Feedback-ID come from the edge, which is untrusted, so each is held to its exact form
// before it reaches a header: a value holding CRLF would otherwise add fields of the edge's choosing.
//
// The canonicalization here is written from RFC 6376 §3.4 alone, apart from smtpedgeservice's
// verifier, so a slip in either fails the other's tests rather than cancelling out.
//
// Off the sidecar_http leg: a page Worker sends no mail (§18.10).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Format values (§14.6, SPEC.md Z5.5), not settings.
const (
	// The fixed signature's first octets, which exactly one header line carries (Z5.5).
	smtpDkimFixedPrefix = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; h=from:date:message-id:x-ur-ref:feedback-id; "
	// The full signature's first octets, which differ from the fixed prefix before its h=.
	smtpDkimFullPrefix = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d="
	// t= and x= are decimal seconds of exactly this many digits, 2001 to 2286, so their length is fixed.
	smtpDkimTimeDigitCount = 10
	// An RSA-2048 signature's octets, whose base64 is 344 characters.
	smtpDkimSignatureByteCount = SmtpDkimRsaKeyBitCount / 8
	// b= is folded into lines of this many base64 characters.
	smtpDkimSignatureLineLength = 72
	// X-UR-Ref: 1. then the base32 of 21 octets (plan-SMTP-small-readings#3).
	smtpXUrRefVersion      = "1."
	smtpXUrRefOctetCount   = 21
	smtpNetTokenOctetCount = 16
	smtpFeedbackIdSuffix   = "urnetwork"
)

// What signs a DKIM digest. SmtpDkimSelector is the one a send uses, its key kept in the keychain. Safe
// for concurrent use.
type SmtpDkimSigner interface {
	// s=, SmtpDkimSelectorLength characters, or with .ur after them under a custom domain's delegation.
	DkimSelector() string
	// d=.
	DkimDomain() string
	// RSASSA-PKCS1-v1_5 over a SHA-256 digest, SmtpDkimRsaKeyBitCount bits.
	SignDkim(digest []byte) ([]byte, error)
}

// The values the edge issued in SmtpPreambleResult that the header block carries (§14.6).
type SmtpIssuedHeaders struct {
	XUrRef     string
	FeedbackId string
}

// What SmtpDkimSign takes beside the message.
type SmtpDkimSignArgs struct {
	// The selector the preamble declared, pinned at it.
	Signer SmtpDkimSigner
	Issued *SmtpIssuedHeaders
	// t=, in whole seconds.
	SignTime time.Time
	// x= less t=: §14.6's 7 days, SmtpSenderSettings.DkimExpireTimeout.
	ExpireTimeout time.Duration
}

// Whether a value is the lowercase unpadded base32 of octetCount octets in its one spelling.
func smtpLowerBase32Form(value string, octetCount int) bool {
	decoded, err := smtpDkimBase32.DecodeString(value)
	return err == nil && len(decoded) == octetCount && smtpDkimBase32.EncodeToString(decoded) == value
}

// Whether a value is X-UR-Ref's 36 characters (plan-SMTP-small-readings#3).
func smtpXUrRefForm(value string) bool {
	token, found := strings.CutPrefix(value, smtpXUrRefVersion)
	return found && len(value) == SmtpXUrRefLength && smtpLowerBase32Form(token, smtpXUrRefOctetCount)
}

// Whether a value is Feedback-ID's 40 characters: n or b, then c, p or t, then the network's report
// token, then urnetwork (plan-SMTP-small-readings#4).
func smtpFeedbackIdForm(value string) bool {
	fields := strings.Split(value, ":")
	return len(value) == SmtpFeedbackIdLength && len(fields) == 4 &&
		(fields[0] == "n" || fields[0] == "b") &&
		(fields[1] == "c" || fields[1] == "p" || fields[1] == "t") &&
		smtpLowerBase32Form(fields[2], smtpNetTokenOctetCount) &&
		fields[3] == smtpFeedbackIdSuffix
}

// The values render writes after the preamble: real ones, or ByteCount's placeholders of equal length.
type smtpDkimValues struct {
	selector   string
	xUrRef     string
	feedbackId string
	signTime   string
	expireTime string
}

// Placeholders of the real values' lengths, for ByteCount and assembly's header block bounds, under a selector of
// one label.
func smtpDkimPlaceholderValues() *smtpDkimValues {
	return &smtpDkimValues{
		selector:   strings.Repeat("a", SmtpDkimSelectorLength),
		xUrRef:     smtpXUrRefVersion + strings.Repeat("a", SmtpXUrRefLength-len(smtpXUrRefVersion)),
		feedbackId: strings.Repeat("a", SmtpFeedbackIdLength),
		signTime:   strings.Repeat("1", smtpDkimTimeDigitCount),
		expireTime: strings.Repeat("1", smtpDkimTimeDigitCount),
	}
}

// RFC 6376 §3.4.2: the name lowercased, the value unfolded with each run of WSP one space and none at
// either end, then CRLF. line is one field's lines, CRLF between them and none at the end.
func smtpDkimRelaxedField(line string) string {
	name, value, _ := strings.Cut(line, ":")
	value = strings.ReplaceAll(value, "\r\n", "")
	words := strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' })
	return strings.ToLower(strings.TrimRight(name, " \t")) + ":" + strings.Join(words, " ") + "\r\n"
}

// b='s value folded into lines, the first continuing the tag's line.
func smtpDkimFoldSignature(signature []byte) string {
	encoded := base64.StdEncoding.EncodeToString(signature)
	var folded strings.Builder
	for 0 < len(encoded) {
		if folded.Len() != 0 {
			folded.WriteString("\r\n\t")
		}
		take := min(len(encoded), smtpDkimSignatureLineLength)
		folded.WriteString(encoded[:take])
		encoded = encoded[take:]
	}
	return folded.String()
}

// The message's header block in DESIGN-DETAILS 3.2.3's order, through the blank line the body follows.
// The head first: X-UR-Ref, Feedback-ID, From, Message-ID and, on a BULK message, List-Unsubscribe-Post,
// then the fixed signature's first line. Then the fixed signature's other lines, the full signature, the
// message's other fields in their order and the blank line; the body, which bh= hashes as assembly
// counted it, goes after it in place (smtpDkimSignSource). Also returns the head's length, its last CRLF
// included, which no value written after the preamble changes. sign nil writes b= as zeros of a
// signature's length, which is all ByteCount and assembly's bounds need.
func (self *SmtpWireMessage) render(values *smtpDkimValues, sign func(digest []byte) ([]byte, error)) ([]byte, int, error) {
	// every field but the two signatures, in the order written: the head's, then the message's others
	fieldLines := []string{"X-UR-Ref: " + values.xUrRef, "Feedback-ID: " + values.feedbackId}
	for _, field := range self.headFields {
		fieldLines = append(fieldLines, field.line())
	}
	headLineCount := len(fieldLines)
	for _, field := range self.fields {
		fieldLines = append(fieldLines, field.line())
	}
	encodedBodyHash := self.bodyHash
	domain := self.headerFromDomain
	unsignedFull := smtpDkimFullPrefix + domain + "; s=" + values.selector + ";\r\n" +
		"\tt=" + values.signTime + "; x=" + values.expireTime + ";\r\n" +
		"\th=" + strings.Join(self.signedFieldNames, ":") + ";\r\n" +
		"\tbh=" + encodedBodyHash + ";\r\n" +
		"\tb="
	// the head's last line, which carries the d= and s= Z5.5 reads
	fixedFirstLine := smtpDkimFixedPrefix + "d=" + domain + "; s=" + values.selector + "; t=" + values.signTime + "; x=" + values.expireTime + ";"
	unsignedFixed := fixedFirstLine + "\r\n" +
		"\tbh=" + encodedBodyHash + ";\r\n" +
		"\tb="
	signed := func(unsigned string, names []string) (string, error) {
		// each name takes the bottom-most instance not yet taken, and one absent adds nothing (§5.4.2)
		var input strings.Builder
		taken := make([]bool, len(fieldLines))
		for _, name := range names {
			for i := len(fieldLines) - 1; 0 <= i; i -= 1 {
				fieldName, _, _ := strings.Cut(fieldLines[i], ":")
				if taken[i] || !strings.EqualFold(fieldName, name) {
					continue
				}
				taken[i] = true
				input.WriteString(smtpDkimRelaxedField(fieldLines[i]))
				break
			}
		}
		input.WriteString(strings.TrimSuffix(smtpDkimRelaxedField(unsigned), "\r\n"))
		signature := make([]byte, smtpDkimSignatureByteCount)
		if sign != nil {
			digest := sha256.Sum256([]byte(input.String()))
			var err error
			if signature, err = sign(digest[:]); err != nil {
				return "", err
			}
			if len(signature) != smtpDkimSignatureByteCount {
				return "", fmt.Errorf("smtp dkim: a %d-octet signature", len(signature))
			}
		}
		return unsigned + smtpDkimFoldSignature(signature), nil
	}
	full, err := signed(unsignedFull, self.signedFieldNames)
	if err != nil {
		return nil, 0, err
	}
	fixed, err := signed(unsignedFixed, []string{"from", "date", "message-id", "x-ur-ref", "feedback-id"})
	if err != nil {
		return nil, 0, err
	}
	var out bytes.Buffer
	writeFields := func(lines []string) error {
		for _, line := range lines {
			folded, err := smtpFoldLine(line)
			if err != nil {
				return err
			}
			out.Write(folded)
		}
		return nil
	}
	if err := writeFields(fieldLines[:headLineCount]); err != nil {
		return nil, 0, err
	}
	headByteCount := out.Len() + len(fixedFirstLine) + len("\r\n")
	out.WriteString(fixed)
	out.WriteString("\r\n")
	out.WriteString(full)
	out.WriteString("\r\n")
	if err := writeFields(fieldLines[headLineCount:]); err != nil {
		return nil, 0, err
	}
	out.WriteString("\r\n")
	return out.Bytes(), headByteCount, nil
}

// The message's final octets, SmtpProofJob.Message: wire with the issued fields and both of §14.6's
// signatures, under the selector the preamble declared. Its length is wire.SignedByteCount(SmtpModeBdat, selector)
// and its dot-stuffed length wire.SignedByteCount(SmtpModeData, selector). Refuses issued values outside their exact
// forms, a signer for another domain, and times whose t= or x= would not be ten digits. The octets come
// whole, for a caller that holds them whole anyway, a test's; a send reads smtpDkimSignSource's instead.
func SmtpDkimSign(wire *SmtpWireMessage, args *SmtpDkimSignArgs) ([]byte, error) {
	signed, err := smtpDkimSignSource(wire, args)
	if err != nil {
		return nil, err
	}
	message := make([]byte, signed.Size())
	if read, err := signed.ReadAt(message, 0); read != len(message) {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return message, nil
}

// SmtpDkimSign's octets as a view, read at offsets (owner decision 815): the signed header block in memory,
// at most HeaderBlockMaxByteCount, ahead of wire's body in place. It reads wire's body, so wire stays open
// while it is read.
func smtpDkimSignSource(wire *SmtpWireMessage, args *SmtpDkimSignArgs) (BlobSource, error) {
	if wire == nil || args == nil || args.Signer == nil || args.Issued == nil {
		return nil, errors.New("smtp dkim: nothing to sign")
	}
	selector := args.Signer.DkimSelector()
	if !smtpDkimSelectorForm(strings.TrimSuffix(selector, smtpDkimDelegatedSuffix)) || args.Signer.DkimDomain() != wire.headerFromDomain {
		return nil, errors.New("smtp dkim: the signer is not the message's selector")
	}
	if !smtpXUrRefForm(args.Issued.XUrRef) || !smtpFeedbackIdForm(args.Issued.FeedbackId) {
		return nil, errors.New("smtp dkim: an issued value is outside its form")
	}
	signTime := args.SignTime.Unix()
	expireTime := args.SignTime.Add(args.ExpireTimeout).Unix()
	signText, expireText := strconv.FormatInt(signTime, 10), strconv.FormatInt(expireTime, 10)
	if args.ExpireTimeout <= 0 || len(signText) != smtpDkimTimeDigitCount || len(expireText) != smtpDkimTimeDigitCount {
		return nil, errors.New("smtp dkim: a signing time outside ten digits")
	}
	values := &smtpDkimValues{
		selector:   selector,
		xUrRef:     args.Issued.XUrRef,
		feedbackId: args.Issued.FeedbackId,
		signTime:   signText,
		expireTime: expireText,
	}
	header, _, err := wire.render(values, args.Signer.SignDkim)
	if err != nil {
		return nil, err
	}
	return BlobConcat(bytes.NewReader(header), wire.body), nil
}
