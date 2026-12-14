package authority

import (
	"errors"

	"github.com/OmniTrustILM/go-sdk/connector/shared/handlerbase"
)

// Option configures a Handler. Returned by every With* helper. Applied in
// order; later options override earlier ones for scalar fields.
type Option func(*Handler) error

// Base lifts shared handlerbase options (base path, max bytes, strict decode,
// logger override) into the authority provider's Option type.
//
//	authority.NewHandler(p,
//	    authority.Base(handlerbase.WithStrictDecode(true)),
//	    authority.WithAuthorityAttributes(attrs),
//	)
func Base(opts ...handlerbase.Option) Option {
	return func(h *Handler) error {
		for _, opt := range opts {
			if err := opt(&h.Config); err != nil {
				return err
			}
		}
		return nil
	}
}

// WithAuthorityAttributes registers the provider backing
// GET /v3/authorityProvider/authorities/attributes.
func WithAuthorityAttributes(p AuthorityAttributeProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("authority attribute provider must not be nil")
		}
		h.authorityAttrs = p
		return nil
	}
}

// WithRAProfileAttributes registers the provider backing
// POST /v3/authorityProvider/authorities/raProfile/attributes.
func WithRAProfileAttributes(p RAProfileAttributeProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("ra profile attribute provider must not be nil")
		}
		h.raProfileAttrs = p
		return nil
	}
}

// WithIssueAttributes registers the provider backing
// POST /v3/authorityProvider/certificates/issue/attributes.
func WithIssueAttributes(p IssueAttributeProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("issue attribute provider must not be nil")
		}
		h.issueAttrs = p
		return nil
	}
}

// WithRequestAttributes registers the provider backing
// POST /v3/authorityProvider/certificates/request/attributes. The route is
// mounted only when this option is set.
func WithRequestAttributes(p RequestAttributeProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("request attribute provider must not be nil")
		}
		h.requestAttrs = p
		return nil
	}
}

// WithRenewAttributes registers the provider backing
// POST /v3/authorityProvider/certificates/renew/attributes. The route is
// mounted only when this option is set.
func WithRenewAttributes(p RenewAttributeProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("renew attribute provider must not be nil")
		}
		h.renewAttrs = p
		return nil
	}
}

// WithIdentifyAttributes registers the provider backing
// POST /v3/authorityProvider/certificates/identify/attributes. The route is
// mounted only when this option is set.
func WithIdentifyAttributes(p IdentifyAttributeProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("identify attribute provider must not be nil")
		}
		h.identifyAttrs = p
		return nil
	}
}

// WithRevokeAttributes registers the provider backing
// POST /v3/authorityProvider/certificates/revoke/attributes.
func WithRevokeAttributes(p RevokeAttributeProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("revoke attribute provider must not be nil")
		}
		h.revokeAttrs = p
		return nil
	}
}

// WithRegisterAttributes registers the provider backing
// POST /v3/authorityProvider/certificates/register/attributes.
func WithRegisterAttributes(p RegisterAttributeProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("register attribute provider must not be nil")
		}
		h.registerAttrs = p
		return nil
	}
}

// WithAttributeDefinitions registers the provider backing the connector-level
// Attributes API: GET /v2/attributes, GET /v2/attributes/{uuid}, and
// POST /v2/attributes/callback. When not supplied, list returns an empty
// definition set and get/callback respond 404.
func WithAttributeDefinitions(p AttributeDefinitionsProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("attribute definitions provider must not be nil")
		}
		h.attributeDefs = p
		return nil
	}
}

// WithRenewalInfo registers the provider backing
// POST /v3/authorityProvider/certificates/renewalInfo. The route is mounted
// only when this option is set, and NewHandler fails when the
// certificateRenewalInfo feature flag is advertised without it.
func WithRenewalInfo(p RenewalInfoProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("renewal info provider must not be nil")
		}
		h.renewalInfo = p
		return nil
	}
}

// WithCertificateTypes registers the provider backing
// POST /v3/authorityProvider/authorities/certificateTypes. The route is mounted
// only when this option is set, so a connector without it answers 404, which Core
// takes for an authority that issues X.509 only.
func WithCertificateTypes(p CertificateTypesProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("certificate types provider must not be nil")
		}
		h.certificateTypes = p
		return nil
	}
}

// WithAuthorityMetadata registers the provider whose metadata
// POST /v3/authorityProvider/authorities returns. Without it the route calls
// Provider.CheckAuthorityConnection and always answers 204.
func WithAuthorityMetadata(p AuthorityMetadataProvider) Option {
	return func(h *Handler) error {
		if p == nil {
			return errors.New("authority metadata provider must not be nil")
		}
		h.authorityMetadata = p
		return nil
	}
}
