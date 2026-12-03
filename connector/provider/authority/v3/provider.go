// Package authority provides the HTTP server adapter for the Authority
// Provider v3 API. Connector authors implement the Provider interface (and
// any subset of the optional attribute provider interfaces) and register the
// resulting Handler with shared.Connector.
//
// Authority v3 is stateless: there are no authority-instance CRUD endpoints.
// Every operation carries the authority identity as request attributes
// (authorityAttributes + raProfileAttributes), so a single connector process
// can front any number of upstream CAs without holding instance state.
//
// v3 is a v2-family spec: info is served at /v2/info, health at /v2/health,
// and error responses use the RFC 9457 ProblemDetail shape — the
// shared.Connector defaults (WriteProblem renderer, v2 info/health) apply
// without extra wiring.
//
// Sync vs async: issue, renew, register and revoke may complete synchronously
// (200/204) or be accepted for asynchronous processing (202 with a meta
// tracking handle that Core replays on /status and /cancel calls). The
// Provider signals which happened through the `accepted` return value. The
// /status endpoints always answer 200 with a CertificateOperationStatus
// response whose `status` field (inProgress / completed / failed) reports
// where the async operation stands.
package authority

import (
	"context"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
)

// Provider is the core business contract every Authority Provider v3
// connector must implement. Methods correspond 1:1 to the operations in
// authority-v3.json.
//
// Returned errors should be *shared.Error (use the sentinel values in
// errors.go or build with shared.NotFound/Invalid/...). Plain errors are
// rendered as 500 INTERNAL_ERROR via the problem renderer.
type Provider interface {
	// --- Certificate Management: issue family -----------------------------

	// Issue signs the CSR in req. Synchronous completion returns
	// (resp, false, nil) and renders 200 with the certificate in
	// resp.CertificateData. Asynchronous acceptance returns (resp, true, nil)
	// and renders 202; resp.Meta must carry the tracking handle Core replays
	// on IssueStatus / CancelIssue.
	Issue(ctx context.Context, req *mdl.CertificateSignRequestDtoV3) (resp *mdl.CertificateDataResponseDtoV3, accepted bool, err error)

	// IssueStatus reports the state of an async issue/renew operation
	// identified by req.Meta. It always renders 200; the returned
	// CertificateOperationStatusResponseDtoV3.Status (inProgress / completed
	// / failed) reports progress, with CertificateData populated once
	// completed. Unknown handles should return ErrOperationNotFound.
	IssueStatus(ctx context.Context, req *mdl.CertificateOperationStatusRequestDtoV3) (*mdl.CertificateOperationStatusResponseDtoV3, error)

	// CancelIssue aborts an in-flight async issue/renew operation. Nil error
	// renders 204. Operations past the point of no return should return
	// ErrCancelRefused (422); unknown handles ErrOperationNotFound (404).
	CancelIssue(ctx context.Context, req *mdl.CertificateOperationCancelRequestDtoV3) error

	// Renew signs a renewal for an existing certificate. Same sync/async
	// semantics as Issue. When req.ReuseKey is true the CSR may be absent
	// and proof-of-possession is delegated to the upstream CA's policy.
	Renew(ctx context.Context, req *mdl.CertificateRenewRequestDtoV3) (resp *mdl.CertificateDataResponseDtoV3, accepted bool, err error)

	// --- Certificate Management: register family --------------------------

	// Register pre-registers a certificate identity at the upstream CA
	// (no CSR involved). Synchronous completion returns (resp, false, nil)
	// -> 200 with resp.Meta identifying the registration (no
	// CertificateData); async acceptance returns (resp, true, nil) -> 202.
	Register(ctx context.Context, req *mdl.CertificateRegistrationRequestDtoV3) (resp *mdl.CertificateDataResponseDtoV3, accepted bool, err error)

	// RegisterStatus reports the state of an async register operation.
	// Same semantics as IssueStatus.
	RegisterStatus(ctx context.Context, req *mdl.CertificateOperationStatusRequestDtoV3) (*mdl.CertificateOperationStatusResponseDtoV3, error)

	// CancelRegister aborts an in-flight async register operation. Same
	// semantics as CancelIssue.
	CancelRegister(ctx context.Context, req *mdl.CertificateOperationCancelRequestDtoV3) error

	// --- Certificate Management: revoke family ----------------------------

	// Revoke revokes the certificate in req. Synchronous completion returns
	// (nil, false, nil) -> bare 204 (revoke carries no response payload).
	// Async acceptance returns (resp, true, nil) -> 202 with resp.Meta as
	// the tracking handle.
	Revoke(ctx context.Context, req *mdl.CertificateRevocationRequestDtoV3) (resp *mdl.CertificateDataResponseDtoV3, accepted bool, err error)

	// RevokeStatus reports the state of an async revoke operation. Always
	// renders 200 with the operation status (same shape as IssueStatus).
	RevokeStatus(ctx context.Context, req *mdl.CertificateOperationStatusRequestDtoV3) (*mdl.CertificateOperationStatusResponseDtoV3, error)

	// CancelRevoke aborts an in-flight async revoke operation. Same
	// semantics as CancelIssue.
	CancelRevoke(ctx context.Context, req *mdl.CertificateOperationCancelRequestDtoV3) error

	// --- Certificate Management: identify ---------------------------------

	// Identify looks up the certificate in req at the upstream CA. Always
	// synchronous; returns 200 with resp.Meta identifying the certificate.
	// Unknown certificates should return ErrCertificateNotFound.
	Identify(ctx context.Context, req *mdl.CertificateIdentificationRequestDtoV3) (*mdl.CertificateIdentificationResponseDtoV3, error)

	// --- Authority Management ---------------------------------------------

	// CheckAuthorityConnection validates the supplied authority attributes
	// by attempting to reach the upstream CA. Nil renders 204; failures
	// should return ErrConnectionFailed or a validation error. Not called
	// when an AuthorityMetadataProvider is registered.
	CheckAuthorityConnection(ctx context.Context, attrs []mdl.RequestAttribute) error

	// GetCrl returns the latest CRL (delta when req.Delta and supported).
	GetCrl(ctx context.Context, req *mdl.CrlRequestDtoV3) (*mdl.CrlResponseDtoV3, error)

	// GetCaCertificates returns the CA certificate chain for the authority
	// identified by the request attributes.
	GetCaCertificates(ctx context.Context, req *mdl.CaCertificatesRequestDtoV3) (*mdl.CaCertificatesResponseDtoV3, error)
}

// RenewalInfoProvider is the optional contract behind
// POST /v3/authorityProvider/certificates/renewalInfo. A connector that
// declares the certificateRenewalInfo feature flag implements it and registers
// it with WithRenewalInfo.
type RenewalInfoProvider interface {
	// RenewalInfo answers one result per request item. The handler has already
	// validated the request (1 to 50 items, unique references) and rewrites an
	// available result with an invalid window to retry; answer retry for items
	// not finished in time.
	RenewalInfo(ctx context.Context, req *mdl.CertificateRenewalInfoRequestDtoV3) (*mdl.CertificateRenewalInfoResponseDtoV3, error)
}

// CertificateTypesProvider is the optional contract behind
// POST /v3/authorityProvider/authorities/certificateTypes. A connector that
// issues certificates of a type other than X.509 implements it and registers it
// with WithCertificateTypes; Core takes a connector without it for an authority
// that issues X.509 only.
type CertificateTypesProvider interface {
	// CertificateTypes lists the certificate types the authority issues, or the
	// types it issues through the RA profile when the request names one. An empty
	// list means X.509 only. The handler leaves out a type listed more than once.
	CertificateTypes(ctx context.Context, req *mdl.CertificateTypesRequestDtoV3) ([]mdl.SupportedCertificateTypeDtoV3, error)
}

// AuthorityMetadataProvider is the optional contract that lets
// POST /v3/authorityProvider/authorities return metadata about the authority,
// which Core stores and shows on the authority detail page. A connector
// registers it with WithAuthorityMetadata; the route then calls it instead of
// Provider.CheckAuthorityConnection.
type AuthorityMetadataProvider interface {
	// CheckAuthorityConnectionWithMetadata validates the authority attributes
	// like CheckAuthorityConnection and returns the authority's metadata. A
	// non-empty list renders 200 with {"metadata": [...]}, an empty one 204.
	// Metadata is shown to every user who can see the authority, so it must
	// never contain secrets.
	CheckAuthorityConnectionWithMetadata(ctx context.Context, attrs []mdl.RequestAttribute) ([]mdl.MetadataAttribute, error)
}
