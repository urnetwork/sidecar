package fill

// An Android app's tie to a site (QD-1828): the site's own Digital Asset Links, which the caller fetched over https from
// https://<host>/.well-known/assetlinks.json with no redirect and no cache. A native form names no site, so the person picks
// a login, and it is filled only where one of its sites lets that very app use its logins.

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// What a site's file may be. Each must be positive, and a file past one proves nothing.
type AppLinkSettings struct {
	// 262,144 bytes.
	MaxByteCount int
	// 1,024 statements.
	MaxStatementCount int
}

// The one default.
func DefaultAppLinkSettings() *AppLinkSettings {
	return &AppLinkSettings{MaxByteCount: 262144, MaxStatementCount: 1024}
}

const (
	appLinkRelation  = "delegate_permission/common.get_login_creds"
	appLinkNamespace = "android_app"
)

// Whether body, a site's assetlinks.json, lets packageName use its logins while every one of signers signs it: its
// statements that delegate get_login_creds to that package list each signer between them. signers are the SHA-256 of the app's current
// certificates, as hex in any case with or without colons. An include statement is not followed.
func AppLinkAllows(body []byte, packageName string, signers []string, settings *AppLinkSettings) bool {
	if settings == nil || packageName == "" || len(signers) == 0 || settings.MaxByteCount < len(body) || !utf8.Valid(body) {
		return false
	}
	wanted := []string{}
	for _, signer := range signers {
		digest := certificateDigest(signer)
		if digest == "" {
			return false
		}
		wanted = append(wanted, digest)
	}
	var statements []json.RawMessage
	if err := json.Unmarshal(body, &statements); err != nil || settings.MaxStatementCount < len(statements) {
		return false
	}
	listed := []string{}
	for _, raw := range statements {
		statement := struct {
			Relation []string `json:"relation"`
			Target   struct {
				Namespace    string   `json:"namespace"`
				PackageName  string   `json:"package_name"`
				Fingerprints []string `json:"sha256_cert_fingerprints"`
			} `json:"target"`
		}{}
		// a statement of another shape says nothing about this app, and the others still count
		if err := json.Unmarshal(raw, &statement); err != nil {
			continue
		}
		if !slices.Contains(statement.Relation, appLinkRelation) || statement.Target.Namespace != appLinkNamespace ||
			statement.Target.PackageName != packageName {
			continue
		}
		for _, fingerprint := range statement.Target.Fingerprints {
			listed = append(listed, certificateDigest(fingerprint))
		}
	}
	return !slices.ContainsFunc(wanted, func(digest string) bool { return !slices.Contains(listed, digest) })
}

// A certificate's SHA-256 as lowercase hex, "" for anything else.
func certificateDigest(text string) string {
	digest := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(text), ":", ""))
	if decoded, err := hex.DecodeString(digest); err != nil || len(decoded) != 32 {
		return ""
	}
	return digest
}
