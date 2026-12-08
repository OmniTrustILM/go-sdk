// Package signatureformatting implements the Signature Formatting Provider v2
// connector interface for content signing: a connector that turns a document
// into the bytes a signer signs, and the signature back into a signed document.
//
// A connector serves one signature family. The handler checks what is common
// to every family (body fields, family, transfer mode, signature algorithm,
// declared levels) and leaves the format to the Provider. The timestamped
// level is optional. A provider whose family declares it also implements
// SignatureTimestamper. NewHandler checks this. A provider that judges
// profiles also implements ProfileValidator.
package signatureformatting

import (
	"context"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/signatureformatting/v2"
)

// Family is the declaration of the signature family a provider serves.
type Family = mdl.SignatureFamilyDeclaration

// Operation names an operation that can carry attribute definitions.
type Operation = mdl.SignatureFormattingOperation

// Attributes are the attribute definitions of one operation. The operator sets
// profile values on the signing profile, and a signing request the profile
// permits may set or override a signing request attribute's value.
type Attributes struct {
	SigningProfile []mdl.BaseAttributeDto
	SigningRequest []mdl.BaseAttributeDto
}

// Provider is the surface every content-signing formatting connector
// implements: its family, the attributes of each operation, and the two
// operations of the signed level.
//
// Family and Attributes are read once by NewHandler. Signing request attributes
// must be data attributes, and a name must have one definition across
// operations. The handler has already checked the body fields, the family, the
// transfer mode, the signature algorithm and the target level when a method
// runs.
type Provider interface {
	Family() Family
	Attributes(op Operation) Attributes
	ComputeDtbs(ctx context.Context, req *mdl.ComputeDtbsRequest) (*mdl.ComputeDtbsResponse, error)
	EmbedSignatureValue(ctx context.Context, req *mdl.EmbedSignatureValueRequest) (*mdl.SignedDocumentResponse, error)
}

// ProfileValidator judges the formatting attributes of a signing profile; a
// provider without it accepts every profile. Returning
// &mdl.ValidateSigningProfileResponse{} allows every transfer mode the family
// declares, so an unusable profile needs at least one attribute error.
type ProfileValidator interface {
	ValidateProfile(ctx context.Context, req *mdl.ValidateSigningProfileRequest) (*mdl.ValidateSigningProfileResponse, error)
}

// SignatureTimestamper serves the timestamped level.
type SignatureTimestamper interface {
	ComputeSignatureTimestampImprint(ctx context.Context, req *mdl.SignedDocumentRequest) (*mdl.TimestampImprintResponse, error)
	EmbedSignatureTimestamp(ctx context.Context, req *mdl.EmbedTimestampRequest) (*mdl.SignedDocumentResponse, error)
}
