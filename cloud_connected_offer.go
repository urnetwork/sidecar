//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// T3, QD-2195. A connected account's eligible price alongside a
// brokered offer. Nothing here chooses the account or authorizes it.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"
)

// Display data only. A cloud choice leads to setup, never to the
// brokerage route, and a named region is still a provider claim.
type CloudEnclaveOffer struct {
	Cloud       string       `json:"cloud"`
	Region      string       `json:"region_claim"`
	Shape       string       `json:"shape_id"`
	Label       ComputeLabel `json:"label"`
	Holder      string       `json:"holder"`
	Disclosure  string       `json:"disclosure"`
	HourNanoUsd uint64       `json:"hour_nano_usd"`
}

// The unexported connection proof lives only across two independent
// reads. Neither it nor its account is a parameter of any launch.
type cloudConnectedProof struct {
	offer                   CloudEnclaveOffer
	terms                   cloudConnectedRate
	scope                   *cloudRegionScope
	stack                   [sha256.Size]byte
	authority, installation uint64
}

// Read the public certificate only. A price must never open the key,
// sign anything or acquire a provider session.
func cloudConnectedDevice(store *CloudCredentialStore, stack *cloudRemovalStack, id Id, now time.Time) bool {
	if stack == nil || stack.Record == nil || stack.Credential == nil || stack.Record.Resources == nil ||
		stack.Record.Step != CloudStepDesignate || stack.Record.StackId != id || stack.Credential.StackId != id ||
		stack.VaultId == (Id{}) || stack.Version == 0 || len(stack.Remove) > 0 || stack.Own == "" ||
		store == nil || store.secrets == nil {
		return false
	}
	resources, credential := stack.Record.Resources, stack.Credential
	if resources.Cloud != credential.Cloud || credential.Cloud != stack.Record.Cloud ||
		resources.Region != credential.Region || credential.Region != stack.Record.Region || resources.Account == "" ||
		resources.Account != credential.Account || len(credential.Identifiers) == 0 {
		return false
	}
	if stack.Record.Cloud == CloudGcp && !cloudGcpSameStack(id, resources.Names, credential.Identifiers) {
		return false
	}
	if stack.Record.Cloud == CloudAws {
		for _, name := range []string{cloudAwsNameProfile, cloudAwsNameRole} {
			value := stack.Record.Resources.Names[name]
			if value == "" || value != stack.Credential.Identifiers[name] {
				return false
			}
		}
	}
	_, name := cloudKeyRecordNames(id)
	der, err := store.secrets.Get(name)
	sum := sha256.Sum256(der)
	if err != nil || hex.EncodeToString(sum[:]) != stack.Own {
		return false
	}
	certificate, err := x509.ParseCertificate(der)
	return err == nil && certificate.IsCA && !now.Before(certificate.NotBefore) && now.Before(certificate.NotAfter) &&
		slices.Equal(certificate.Subject.OrganizationalUnit, []string{id.String()}) && certificate.CheckSignatureFrom(certificate) == nil
}

// Reuse the installed wizard's fresh signed record and complete public
// trust-anchor check. No reauthorization, revocation or status request.
func (self *CloudWizard) connectedOffer(ctx context.Context, id Id, request CloudPlanArgs) *cloudConnectedProof {
	local := self.args.Sidecar
	enrollment := local.cloudRevokeEnrollment()
	effects, installation, _ := local.cloudRevokeEffects(enrollment)
	reader, ok := effects.(*cloudRevokeHost)
	if !ok || reader == nil || reader.wizard != self || !reader.current() || enrollment.identity == nil || ctx.Err() != nil {
		return nil
	}
	authority, version := local.revokeAuthority()
	if authority == nil {
		return nil
	}
	device := enrollment.identity.SidecarId
	signer := authority.Admission(device)
	if signer == nil || signer.MemberId == (Id{}) || len(signer.TagIds) > 0 || !authority.Consented(device, signer.MemberId) {
		return nil
	}
	stack, err := reader.stack(ctx, id, authority, signer.MemberId)
	if err != nil || !cloudConnectedDevice(self.args.Credentials, stack, id, self.args.Now()) {
		return nil
	}
	account := stack.Credential.Account
	request.Cloud, request.Region = stack.Record.Cloud, stack.Record.Region
	scope := self.regionScope(request)
	if scope == nil || !scope.identity.equal(enrollment.identity) || scope.member != signer.MemberId || !reader.current() {
		return nil
	}
	pin := authority.Pin()
	if pin == nil || scope.version != pin.GetVersion() || scope.chain != string(pin.GetChain()) {
		return nil
	}
	terms := self.connectedPrice(request, account)
	if terms == nil {
		return nil
	}
	if !scope.matches(self.regionScope(request)) || !reader.current() || ctx.Err() != nil {
		return nil
	}
	return cloudConnectedDisplay(terms, scope, stack, version, installation)
}

// Bind the entire verified record, local credential, certificate and
// authorization versions to the price without disclosing any of them.
func cloudConnectedDisplay(terms *cloudConnectedRate, scope *cloudRegionScope, stack *cloudRemovalStack, version, installation uint64) *cloudConnectedProof {
	request := terms.plan
	holder, line, ok := cloudRegionDisclosure(request.Cloud, terms.machine, scope.label)
	hour, err := cloudEnclaveEstimate(&terms.price)
	if !ok || err != nil || hour == 0 || !enclaveRegionClaim(request.Region) || request.Region == "" {
		return nil
	}
	record, err := json.Marshal(stack)
	if err != nil {
		return nil
	}
	return &cloudConnectedProof{terms: *terms, scope: scope, stack: sha256.Sum256(record), authority: version, installation: installation,
		offer: CloudEnclaveOffer{Cloud: request.Cloud, Region: request.Region, Shape: request.Shape, Label: scope.label, Holder: holder, Disclosure: line, HourNanoUsd: hour}}
}

// Re-read every potential row, including newly disconnected cases.
// Ambiguous accounts for the same cloud and region have no display row.
func cloudConnectedOffers(ctx context.Context, request CloudPlanArgs, inventory func() ([]Id, error), read func(context.Context, Id, CloudPlanArgs) *cloudConnectedProof) ([]CloudEnclaveOffer, error) {
	if request.Cloud != "" || request.Region != "" || !cloudEnclaveKind(request.Kind) || !enclaveLaunchWord(request.Shape) || request.DataDiskGiB < 0 || ctx.Err() != nil {
		return nil, ErrCloudEnclaveEvidence
	}
	ids, err := inventory()
	if err != nil || len(ids) == 0 {
		return nil, ErrCloudEnclaveEvidence
	}
	before := make(map[Id]*cloudConnectedProof, len(ids))
	for _, id := range ids {
		if _, dup := before[id]; dup || id == (Id{}) || ctx.Err() != nil {
			return nil, ErrCloudEnclaveEvidence
		}
		before[id] = read(ctx, id, request)
	}
	rows := []CloudEnclaveOffer{}
	seen := map[[2]string]int{}
	for _, id := range ids {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		first, latest := before[id], read(ctx, id, request)
		if latest == nil && first == nil {
			continue
		}
		if latest == nil || first == nil || !first.scope.matches(latest.scope) || first.stack != latest.stack ||
			first.authority != latest.authority || first.installation != latest.installation || first.terms != latest.terms ||
			first.offer != latest.offer || latest.terms.plan.Kind != request.Kind || latest.offer.Shape != request.Shape {
			return nil, ErrCloudEnclaveEvidence
		}
		row := latest.offer
		rows = append(rows, row)
		seen[[2]string{row.Cloud, row.Region}]++
	}
	rows = slices.DeleteFunc(rows, func(row CloudEnclaveOffer) bool { return seen[[2]string{row.Cloud, row.Region}] != 1 })
	current, err := inventory()
	if err != nil || !slices.Equal(ids, current) || len(rows) == 0 || ctx.Err() != nil {
		return nil, ErrCloudEnclaveEvidence
	}
	slices.SortFunc(rows, func(a, b CloudEnclaveOffer) int {
		return cmp.Or(cmp.Compare(a.HourNanoUsd, b.HourNanoUsd), cmp.Compare(a.Cloud, b.Cloud), cmp.Compare(a.Region, b.Region))
	})
	return rows, nil
}

// Compare connected clouds for this exact shape. No regional timing,
// account selection, provider request or plan creation occurs here.
func (self *CloudWizard) EnclaveOffers(ctx context.Context, request CloudPlanArgs) ([]CloudEnclaveOffer, error) {
	if self == nil || self.args == nil || self.args.Sidecar == nil || self.args.Credentials == nil || self.args.Stacks == nil ||
		self.settings == nil || self.args.Now == nil {
		return nil, ErrCloudEnclaveEvidence
	}
	return cloudConnectedOffers(ctx, request, self.args.Credentials.StackIds, self.connectedOffer)
}
