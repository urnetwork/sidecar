//go:build !sidecar_http && (!js || sidecar_page) && !ios_extension

// FakeGcp's IAM (cloud_fake_gcp.go's comment; DESIGN-COMPUTE.md §11.3's kept credential and its scope, §22.4's fake
// clouds): service accounts with their own policies, custom roles, the workload identity pool and its X.509
// providers, the STS's exchange over mTLS, generateAccessToken, and the check every other call passes through.
//
//	principals  the owner's sign-in may do anything in the project; a service account's token holds what its bindings
//	            grant: a custom role bound on the instance or disk the call names, or on the project, a binding's
//	            condition holding where it has one; a federated token may only impersonate a service account whose
//	            policy grants roles/iam.workloadIdentityUser to its pool's principals
//	conditions  the one form the adapter writes, resource.name.startsWith("<prefix>"), over the resource's name with
//	            the project's number, as IAM names a pool's providers; any other expression holds for nothing. Whether
//	            IAM takes a condition on a binding of the providers' permissions at all is SetProviderConditions'
//	            (vendor detail 4); refused, setIamPolicy answers 400
//	exchange    the audience must name a provider of a pool that exists; the chain presented over mTLS, its subject
//	            token the same chain, must verify to that provider's trust store for client auth on the fake's clock;
//	            the federated principal's subject is the leaf's common name, the provider's attribute mapping
//
// What the fake holds is kept for the tests' checks; nothing here holds a real credential.

package sidecartest

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// One binding of an IAM policy, as the APIs carry it.
type fakeGcpBinding struct {
	Role      string                   `json:"role"`
	Members   []string                 `json:"members"`
	Condition *fakeGcpBindingCondition `json:"condition,omitempty"`
}

// A binding's condition.
type fakeGcpBindingCondition struct {
	Title      string `json:"title"`
	Expression string `json:"expression"`
}

// A binding as a test reads it: its condition's expression, "" for none.
type FakeGcpBinding struct {
	Role      string
	Members   []string
	Condition string
}

// The binding as a test reads it.
func (self fakeGcpBinding) export() FakeGcpBinding {
	exported := FakeGcpBinding{Role: self.Role, Members: slices.Clone(self.Members)}
	if self.Condition != nil {
		exported.Condition = self.Condition.Expression
	}
	return exported
}

// A setIamPolicy body's bindings.
func fakeGcpReadPolicy(call *fakeGcpRequest) ([]fakeGcpBinding, bool) {
	read := struct {
		Policy *struct {
			Bindings []fakeGcpBinding `json:"bindings"`
		} `json:"policy"`
	}{}
	if !call.decode(&read) || read.Policy == nil {
		return nil, false
	}
	return read.Policy.Bindings, true
}

// A service account the fake holds.
type fakeGcpAccount struct {
	policy []fakeGcpBinding
}

// A provider the fake holds: its trust store.
type fakeGcpProvider struct {
	anchors []*x509.Certificate
}

// What FakeGcp's IAM holds. FakeGcp's stateLock guards it.
type fakeGcpIam struct {
	accounts map[string]*fakeGcpAccount
	roles    map[string][]string
	// pool id to provider id to provider
	pools                 map[string]map[string]*fakeGcpProvider
	conditionsOnProviders bool
}

// An empty IAM that takes conditions on the providers' role.
func newFakeGcpIam() *fakeGcpIam {
	return &fakeGcpIam{
		accounts:              map[string]*fakeGcpAccount{},
		roles:                 map[string][]string{},
		pools:                 map[string]map[string]*fakeGcpProvider{},
		conditionsOnProviders: true,
	}
}

// What IAM holds, as kind:name.
func (self *fakeGcpIam) resourcesWithLock() []string {
	resources := []string{}
	for email, account := range self.accounts {
		resources = append(resources, "service_account:"+email)
		for _, binding := range account.policy {
			for _, member := range binding.Members {
				resources = append(resources, "account_binding:"+email+":"+binding.Role+"="+member)
			}
		}
	}
	for role := range self.roles {
		resources = append(resources, "role:"+role)
	}
	for pool, providers := range self.pools {
		resources = append(resources, "pool:"+pool)
		for provider := range providers {
			resources = append(resources, "provider:"+pool+"/"+provider)
		}
	}
	sort.Strings(resources)
	return resources
}

// Whether a condition may stand on a binding of role: not where the role holds a providers' permission and
// SetProviderConditions refused them.
func (self *fakeGcpIam) conditionsAllowedWithLock(role string) bool {
	if self.conditionsOnProviders {
		return true
	}
	for _, permission := range self.roles[role] {
		if strings.HasPrefix(permission, "iam.workloadIdentityPoolProviders.") {
			return false
		}
	}
	return true
}

// Whether IAM takes a condition on a binding of a role that holds the providers' permissions (vendor detail 4).
func (self *FakeGcp) SetProviderConditions(allowed bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.iam.conditionsOnProviders = allowed
}

// The person deletes a provider in the console, closing that device's access.
func (self *FakeGcp) DeleteProvider(pool string, provider string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.iam.pools[pool], provider)
}

// The person deletes a service account in the console.
func (self *FakeGcp) DeleteServiceAccount(email string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.iam.accounts, email)
}

// The providers of pool, sorted.
func (self *FakeGcp) Providers(pool string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	providers := []string{}
	for provider := range self.iam.pools[pool] {
		providers = append(providers, provider)
	}
	sort.Strings(providers)
	return providers
}

// The permissions of a custom role, nil where there is none.
func (self *FakeGcp) RolePermissions(role string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.iam.roles[role])
}

// The policy of a service account.
func (self *FakeGcp) ServiceAccountPolicy(email string) []FakeGcpBinding {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bindings := []FakeGcpBinding{}
	if account, ok := self.iam.accounts[email]; ok {
		for _, binding := range account.policy {
			bindings = append(bindings, binding.export())
		}
	}
	return bindings
}

// The policy bound on an instance, for a scope check.
func (self *FakeGcp) InstancePolicy(name string) []FakeGcpBinding {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bindings := []FakeGcpBinding{}
	if vm, ok := self.instances[name]; ok {
		for _, binding := range vm.policy {
			bindings = append(bindings, binding.export())
		}
	}
	return bindings
}

// The resource name a condition reads: a project path naming the project's id named again by its number, as IAM
// names a pool's providers.
func (self *FakeGcp) conditionResourceWithLock(resource string) string {
	if rest, ok := strings.CutPrefix(resource, "projects/"+self.args.Project+"/"); ok {
		return "projects/" + self.args.ProjectNumber + "/" + rest
	}
	return resource
}

// Whether condition holds for resource (the file's comment).
func (self *FakeGcp) conditionHoldsWithLock(condition *fakeGcpBindingCondition, resource string) bool {
	if condition == nil {
		return true
	}
	argument, ok := strings.CutPrefix(condition.Expression, "resource.name.startsWith(")
	if !ok || !strings.HasSuffix(argument, ")") {
		return false
	}
	prefix := ""
	if err := json.Unmarshal([]byte(strings.TrimSuffix(argument, ")")), &prefix); err != nil || prefix == "" {
		return false
	}
	return strings.HasPrefix(self.conditionResourceWithLock(resource), prefix)
}

// Whether bindings grant principal's service account permission on resource.
func (self *FakeGcp) bindingsGrantWithLock(bindings []fakeGcpBinding, email string, permission string, resource string) bool {
	for _, binding := range bindings {
		if !slices.Contains(binding.Members, "serviceAccount:"+email) {
			continue
		}
		if !slices.Contains(self.iam.roles[binding.Role], permission) {
			continue
		}
		if self.conditionHoldsWithLock(binding.Condition, resource) {
			return true
		}
	}
	return false
}

// Whether principal holds permission on resource through the project's policy (the file's comment).
func (self *FakeGcp) allowedWithLock(principal *fakeGcpPrincipal, permission string, resource string) bool {
	return self.allowedOnWithLock(principal, permission, resource, nil)
}

// Whether principal holds permission on resource through the project's policy or the resource's own.
func (self *FakeGcp) allowedOnWithLock(principal *fakeGcpPrincipal, permission string, resource string,
	resourcePolicy []fakeGcpBinding) bool {
	if principal == nil {
		return false
	}
	switch principal.kind {
	case "owner":
		return true
	case "service_account":
		if _, ok := self.iam.accounts[principal.email]; !ok {
			return false
		}
		return self.bindingsGrantWithLock(self.projectPolicy, principal.email, permission, resource) ||
			self.bindingsGrantWithLock(resourcePolicy, principal.email, permission, resource)
	}
	return false
}

// A long-running IAM operation on resource.
func (self *FakeGcp) iamOperationWithLock(request *http.Request, resource string) *http.Response {
	value := make([]byte, 8)
	rand.Read(value)
	name := self.conditionResourceWithLock(resource) + "/operations/op-" + hex.EncodeToString(value)
	self.operations[name] = self.operationReads
	return fakeGcpAnswer(request, http.StatusOK, map[string]any{"name": name, "done": self.operationReads == 0})
}

// The IAM API (the file's comment).
func (self *FakeGcp) iamWithLock(call *fakeGcpRequest) *http.Response {
	request := call.request
	rest, ok := strings.CutPrefix(call.path, "/v1/projects/"+self.args.Project)
	if !ok {
		rest, ok = strings.CutPrefix(call.path, "/v1/projects/"+self.args.ProjectNumber)
	}
	if !ok {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	project := "projects/" + self.args.Project
	denied := fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
	parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	// operations of a pool or a provider
	if 2 <= len(parts) && parts[len(parts)-2] == "operations" && call.method == http.MethodGet {
		permission := "iam.workloadIdentityPools.get"
		if slices.Contains(parts, "providers") {
			permission = "iam.workloadIdentityPoolProviders.get"
		}
		resource := project + "/" + strings.Join(parts[:len(parts)-2], "/")
		if !self.allowedWithLock(call.principal, permission, resource) {
			return denied
		}
		name := self.conditionResourceWithLock(project + rest)
		reads, ok := self.operations[name]
		if !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		if 0 < reads {
			self.operations[name] = reads - 1
		}
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"name": name, "done": reads <= 1})
	}
	switch {
	case rest == "/serviceAccounts" && call.method == http.MethodPost:
		if !self.allowedWithLock(call.principal, "iam.serviceAccounts.create", project) {
			return denied
		}
		read := struct {
			AccountId string `json:"accountId"`
		}{}
		if !call.decode(&read) || len(read.AccountId) < 6 || 30 < len(read.AccountId) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		email := read.AccountId + "@" + self.args.Project + ".iam.gserviceaccount.com"
		if _, ok := self.iam.accounts[email]; ok {
			return fakeGcpError(request, http.StatusConflict, "ALREADY_EXISTS")
		}
		self.iam.accounts[email] = &fakeGcpAccount{}
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"email": email, "name": project + "/serviceAccounts/" + email})
	case len(parts) == 2 && parts[0] == "serviceAccounts" && strings.HasSuffix(parts[1], ":setIamPolicy") &&
		call.method == http.MethodPost:
		email := strings.TrimSuffix(parts[1], ":setIamPolicy")
		if !self.allowedWithLock(call.principal, "iam.serviceAccounts.setIamPolicy", project+"/serviceAccounts/"+email) {
			return denied
		}
		account, ok := self.iam.accounts[email]
		if !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		bindings, ok := fakeGcpReadPolicy(call)
		if !ok {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		account.policy = bindings
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"bindings": bindings})
	case len(parts) == 2 && parts[0] == "serviceAccounts" && call.method == http.MethodDelete:
		if !self.allowedWithLock(call.principal, "iam.serviceAccounts.delete", project+"/serviceAccounts/"+parts[1]) {
			return denied
		}
		if _, ok := self.iam.accounts[parts[1]]; !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		delete(self.iam.accounts, parts[1])
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{})
	case rest == "/roles" && call.method == http.MethodPost:
		if !self.allowedWithLock(call.principal, "iam.roles.create", project) {
			return denied
		}
		read := struct {
			RoleId string `json:"roleId"`
			Role   struct {
				IncludedPermissions []string `json:"includedPermissions"`
			} `json:"role"`
		}{}
		if !call.decode(&read) || read.RoleId == "" || strings.Contains(read.RoleId, "-") ||
			len(read.Role.IncludedPermissions) == 0 {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		name := project + "/roles/" + read.RoleId
		if _, ok := self.iam.roles[name]; ok {
			return fakeGcpError(request, http.StatusConflict, "ALREADY_EXISTS")
		}
		self.iam.roles[name] = slices.Clone(read.Role.IncludedPermissions)
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"name": name})
	case len(parts) == 2 && parts[0] == "roles" && call.method == http.MethodDelete:
		name := project + "/roles/" + parts[1]
		if !self.allowedWithLock(call.principal, "iam.roles.delete", name) {
			return denied
		}
		if _, ok := self.iam.roles[name]; !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		delete(self.iam.roles, name)
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"name": name, "deleted": true})
	case rest == "/locations/global/workloadIdentityPools" && call.method == http.MethodPost:
		pool := call.query.Get("workloadIdentityPoolId")
		resource := project + "/locations/global/workloadIdentityPools/" + pool
		if !self.allowedWithLock(call.principal, "iam.workloadIdentityPools.create", resource) {
			return denied
		}
		if pool == "" || 32 < len(pool) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		if _, ok := self.iam.pools[pool]; ok {
			return fakeGcpError(request, http.StatusConflict, "ALREADY_EXISTS")
		}
		self.iam.pools[pool] = map[string]*fakeGcpProvider{}
		return self.iamOperationWithLock(request, resource)
	case len(parts) == 4 && parts[2] == "workloadIdentityPools" && call.method == http.MethodDelete:
		resource := project + rest
		if !self.allowedWithLock(call.principal, "iam.workloadIdentityPools.delete", resource) {
			return denied
		}
		if _, ok := self.iam.pools[parts[3]]; !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		delete(self.iam.pools, parts[3])
		return self.iamOperationWithLock(request, resource)
	case len(parts) == 5 && parts[2] == "workloadIdentityPools" && parts[4] == "providers" && call.method == http.MethodPost:
		provider := call.query.Get("workloadIdentityPoolProviderId")
		resource := project + rest + "/" + provider
		if !self.allowedWithLock(call.principal, "iam.workloadIdentityPoolProviders.create", resource) {
			return denied
		}
		providers, ok := self.iam.pools[parts[3]]
		if !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		if provider == "" || 32 < len(provider) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		if _, ok := providers[provider]; ok {
			return fakeGcpError(request, http.StatusConflict, "ALREADY_EXISTS")
		}
		read := struct {
			AttributeMapping map[string]string `json:"attributeMapping"`
			X509             struct {
				TrustStore struct {
					TrustAnchors []struct {
						PemCertificate string `json:"pemCertificate"`
					} `json:"trustAnchors"`
				} `json:"trustStore"`
			} `json:"x509"`
		}{}
		if !call.decode(&read) || read.AttributeMapping["google.subject"] != "assertion.subject.dn.cn" {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		anchors := []*x509.Certificate{}
		for _, anchor := range read.X509.TrustStore.TrustAnchors {
			block, _ := pem.Decode([]byte(anchor.PemCertificate))
			if block == nil || block.Type != "CERTIFICATE" {
				return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
			}
			certificate, err := x509.ParseCertificate(block.Bytes)
			if err != nil || !certificate.IsCA {
				return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
			}
			anchors = append(anchors, certificate)
		}
		// a trust store takes three anchors at most
		if len(anchors) == 0 || 3 < len(anchors) {
			return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
		}
		providers[provider] = &fakeGcpProvider{anchors: anchors}
		return self.iamOperationWithLock(request, resource)
	case len(parts) == 6 && parts[2] == "workloadIdentityPools" && parts[4] == "providers" && call.method == http.MethodGet:
		resource := project + rest
		if !self.allowedWithLock(call.principal, "iam.workloadIdentityPoolProviders.get", resource) {
			return denied
		}
		provider := self.iam.pools[parts[3]][parts[5]]
		if provider == nil {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		var anchors []map[string]string
		for _, cert := range provider.anchors {
			encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			anchors = append(anchors, map[string]string{"pemCertificate": string(encoded)})
		}
		return fakeGcpAnswer(request, http.StatusOK, map[string]any{"name": resource, "x509": map[string]any{"trustStore": map[string]any{"trustAnchors": anchors}}})
	case len(parts) == 6 && parts[2] == "workloadIdentityPools" && parts[4] == "providers" && call.method == http.MethodDelete:
		resource := project + rest
		if !self.allowedWithLock(call.principal, "iam.workloadIdentityPoolProviders.delete", resource) {
			return denied
		}
		providers := self.iam.pools[parts[3]]
		if _, ok := providers[parts[5]]; !ok {
			return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
		}
		delete(providers, parts[5])
		return self.iamOperationWithLock(request, resource)
	}
	return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
}

// The STS's exchange over mTLS (the file's comment). A refusal answers OAuth's error, as the STS does.
func (self *FakeGcp) stsWithLock(call *fakeGcpRequest) *http.Response {
	request := call.request
	refuse := func(status int, code string) *http.Response {
		return fakeGcpAnswer(request, status, map[string]any{"error": code, "error_description": "fake: " + code})
	}
	if call.path != "/v1/token" || call.method != http.MethodPost {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	if call.chain == nil {
		return refuse(http.StatusBadRequest, "invalid_request")
	}
	form, err := url.ParseQuery(string(call.body))
	if err != nil || form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
		form.Get("subject_token_type") != "urn:ietf:params:oauth:token-type:mtls" ||
		form.Get("requested_token_type") != "urn:ietf:params:oauth:token-type:access_token" ||
		form.Get("scope") != fakeGcpCloudPlatformScope {
		return refuse(http.StatusBadRequest, "invalid_request")
	}
	audience, ok := strings.CutPrefix(form.Get("audience"), "//iam.googleapis.com/projects/"+self.args.ProjectNumber+
		"/locations/global/workloadIdentityPools/")
	pool, provider, cut := strings.Cut(audience, "/providers/")
	if !ok || !cut {
		return refuse(http.StatusBadRequest, "invalid_target")
	}
	trusted, ok := self.iam.pools[pool][provider]
	if !ok {
		return refuse(http.StatusBadRequest, "invalid_target")
	}
	subjectChain := []string{}
	if json.Unmarshal([]byte(form.Get("subject_token")), &subjectChain) != nil || len(subjectChain) == 0 ||
		subjectChain[0] != base64.StdEncoding.EncodeToString(call.chain[0]) {
		return refuse(http.StatusBadRequest, "invalid_grant")
	}
	leaf, err := x509.ParseCertificate(call.chain[0])
	if err != nil {
		return refuse(http.StatusBadRequest, "invalid_grant")
	}
	roots := x509.NewCertPool()
	for _, anchor := range trusted.anchors {
		roots.AddCert(anchor)
	}
	intermediates := x509.NewCertPool()
	for _, der := range call.chain[1:] {
		if certificate, err := x509.ParseCertificate(der); err == nil {
			intermediates.AddCert(certificate)
		}
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: self.args.Clock.Now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil || leaf.Subject.CommonName == "" {
		return refuse(http.StatusBadRequest, "invalid_grant")
	}
	token := self.issueWithLock(&fakeGcpPrincipal{
		kind: "federated", pool: pool, subject: leaf.Subject.CommonName, expiresAt: self.args.Clock.Now().Add(time.Hour),
	})
	return fakeGcpAnswer(request, http.StatusOK, map[string]any{
		"access_token": token, "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
		"token_type": "Bearer", "expires_in": 3600,
	})
}

// generateAccessToken (the file's comment): a federated principal of a pool the account's policy names, or the owner.
func (self *FakeGcp) iamCredentialsWithLock(call *fakeGcpRequest) *http.Response {
	request := call.request
	email, ok := strings.CutPrefix(call.path, "/v1/projects/-/serviceAccounts/")
	email, act := strings.CutSuffix(email, ":generateAccessToken")
	if !ok || !act || call.method != http.MethodPost {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	principal := call.principal
	account, exists := self.iam.accounts[email]
	switch {
	case principal == nil:
		return fakeGcpError(request, http.StatusUnauthorized, "UNAUTHENTICATED")
	case principal.kind == "owner":
	case principal.kind == "federated":
		allowed := false
		if exists {
			poolSet := "principalSet://iam.googleapis.com/projects/" + self.args.ProjectNumber +
				"/locations/global/workloadIdentityPools/" + principal.pool + "/*"
			for _, binding := range account.policy {
				if binding.Role == "roles/iam.workloadIdentityUser" && binding.Condition == nil &&
					slices.Contains(binding.Members, poolSet) {
					allowed = true
				}
			}
		}
		if !allowed {
			return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
		}
	default:
		return fakeGcpError(request, http.StatusForbidden, "PERMISSION_DENIED")
	}
	if !exists {
		return fakeGcpError(request, http.StatusNotFound, "NOT_FOUND")
	}
	read := struct {
		Scope    []string `json:"scope"`
		Lifetime string   `json:"lifetime"`
	}{}
	if !call.decode(&read) || !slices.Contains(read.Scope, fakeGcpCloudPlatformScope) {
		return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
	}
	lifetime, err := time.ParseDuration(read.Lifetime)
	if err != nil || lifetime <= 0 || time.Hour < lifetime {
		return fakeGcpError(request, http.StatusBadRequest, "INVALID_ARGUMENT")
	}
	expiresAt := self.args.Clock.Now().Add(lifetime)
	token := self.issueWithLock(&fakeGcpPrincipal{kind: "service_account", email: email, expiresAt: expiresAt})
	return fakeGcpAnswer(request, http.StatusOK, map[string]any{
		"accessToken": token, "expireTime": expiresAt.UTC().Format(time.RFC3339),
	})
}
