// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	personalTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	tenantTemplate = microsoftBase + "{tenantid}/v2.0"
)

func tenantIssuer(id string) string { return microsoftBase + id + "/v2.0" }
func validTenant(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u != uuid.Nil && u.String() == id
}

func (p *provider) alias() bool {
	return p.tenant == "common" || p.tenant == "organizations" || p.tenant == "consumers"
}

func (p *provider) metadataIssuer() string {
	if p.tenant == "consumers" {
		return tenantIssuer(personalTenant)
	}
	if p.alias() {
		return tenantTemplate
	}
	return p.Issuer
}

func (p *provider) accepts(issuer string) bool {
	if p.tenant == "" {
		return issuer == p.Issuer
	}
	id := strings.TrimSuffix(strings.TrimPrefix(issuer, microsoftBase), "/v2.0")
	if !validTenant(id) || issuer != tenantIssuer(id) || p.MicrosoftTenants != nil && !slices.Contains(p.MicrosoftTenants, id) {
		return false
	}
	switch p.tenant {
	case "common":
		return true
	case "organizations":
		return id != personalTenant
	case "consumers":
		return id == personalTenant
	default:
		return id == p.tenant
	}
}

func (p *provider) configureTenant() error {
	p.tenant = strings.TrimSuffix(strings.TrimPrefix(p.Issuer, microsoftBase), "/v2.0")
	if p.Issuer != tenantIssuer(p.tenant) || !p.alias() && !validTenant(p.tenant) {
		return ErrInvalid
	}
	ids := slices.Clone(p.MicrosoftTenants)
	if ids != nil && len(ids) == 0 {
		return ErrInvalid
	}
	for _, id := range ids {
		if !p.accepts(tenantIssuer(id)) {
			return ErrInvalid
		}
	}
	slices.Sort(ids)
	p.MicrosoftTenants = slices.Compact(ids)
	return nil
}

func (p *provider) overlaps(other *provider) bool {
	if p.tenant == "" || other.tenant == "" {
		return p.Issuer == other.Issuer
	}
	for _, v := range []*provider{p, other} {
		if v.MicrosoftTenants != nil {
			for _, id := range v.MicrosoftTenants {
				if p.accepts(tenantIssuer(id)) && other.accepts(tenantIssuer(id)) {
					return true
				}
			}
			return false
		}
	}
	if !p.alias() {
		return other.accepts(p.Issuer)
	}
	if !other.alias() {
		return p.accepts(other.Issuer)
	}
	return p.tenant == "common" || other.tenant == "common" || p.tenant == other.tenant
}

func (s *oidcService) providerFor(issuer string) *provider {
	if s != nil {
		for _, p := range s.providers {
			if p.accepts(issuer) {
				return p
			}
		}
	}
	return nil
}

func (s *oidcService) usableIssuer(issuer string, now time.Time) bool {
	p := s.providerFor(issuer)
	return p != nil && p.usable(now)
}
