package signatureformatting

import (
	"errors"
	"fmt"
	"net/http"
	"slices"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/signatureformatting/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
	"github.com/OmniTrustILM/go-sdk/connector/shared/handlerbase"
)

// DefaultBasePath is the prefix of both route groups the handler mounts.
const DefaultBasePath = "/v2/signatureProvider"

// The route groups under the base path: the configuration shared by every
// formatting workflow, and the content-signing operations.
const (
	formattingPrefix     = "/formatting"
	contentSigningPrefix = "/contentSigning"
)

// InterfaceVersion is reported via /v2/info as the implemented version of the
// "signatureFormatting" connector interface.
const InterfaceVersion = shared.VersionV2

// Handler mounts the Signature Formatting Provider v2 routes of a
// content-signing connector. Shared info, health and metrics come from
// shared.Connector.
type Handler struct {
	handlerbase.Config
	provider Provider
	decl     *declaration

	validator ProfileValidator

	// Set only when the family declares the level they serve.
	sigStamp SignatureTimestamper
	arcStamp ArchiveTimestamper
	extender Extender
}

// NewHandler reads the provider's family and the attributes of every operation
// once, refusing a malformed declaration or one that needs an optional
// capability the provider lacks. It adds the contentSigning feature and refuses
// a configured timestamping feature.
func NewHandler(p Provider, opts ...Option) (*Handler, error) {
	if p == nil {
		return nil, errors.New("signatureformatting v2: provider must not be nil")
	}
	decl, err := newDeclaration(p)
	if err != nil {
		return nil, fmt.Errorf("signatureformatting v2: %w", err)
	}
	h := &Handler{Config: handlerbase.NewConfig(DefaultBasePath), provider: p, decl: decl}
	h.validator, _ = p.(ProfileValidator)
	if h.sigStamp, err = capability[SignatureTimestamper](p, decl, mdl.SIGNATURELEVEL_TIMESTAMPED, "SignatureTimestamper"); err != nil {
		return nil, fmt.Errorf("signatureformatting v2: %w", err)
	}
	if h.extender, err = capability[Extender](p, decl, mdl.SIGNATURELEVEL_LONG_TERM, "Extender"); err != nil {
		return nil, fmt.Errorf("signatureformatting v2: %w", err)
	}
	if h.arcStamp, err = capability[ArchiveTimestamper](p, decl, mdl.SIGNATURELEVEL_ARCHIVAL, "ArchiveTimestamper"); err != nil {
		return nil, fmt.Errorf("signatureformatting v2: %w", err)
	}
	// Core finds a content-signing connector by this feature.
	advertiseContentSigning := Base(handlerbase.WithFeatures(string(mdl.FEATUREFLAG_CONTENT_SIGNING)))
	if err := handlerbase.ApplyOptions(h, append(slices.Clip(opts), advertiseContentSigning), "signatureformatting v2"); err != nil {
		return nil, err
	}
	if err := h.rejectStandaloneTimestampingFeature(); err != nil {
		return nil, err
	}
	return h, nil
}

// rejectStandaloneTimestampingFeature fails on the timestamping feature, which
// selects the standalone timestamping workflow of signatureFormatting v1.
func (h *Handler) rejectStandaloneTimestampingFeature() error {
	if slices.Contains(h.Features, string(mdl.FEATUREFLAG_TIMESTAMPING)) {
		return errors.New("signatureformatting v2: the timestamping feature selects signatureFormatting v1")
	}
	return nil
}

// Interface satisfies shared.Registrable with the "signatureFormatting"
// interface at version v2. Its features are contentSigning and any set through
// Base(handlerbase.WithFeatures(...)).
func (h *Handler) Interface() shared.InterfaceInfo {
	return h.InterfaceInfo(shared.InterfaceCodeSignatureFormatting, InterfaceVersion)
}

// Mount attaches every Signature Formatting Provider v2 route onto r, those of
// optional operations included. For a level the family does not declare, a
// signing call answers with a problem and an attribute listing with empty lists.
func (h *Handler) Mount(r shared.Router) {
	formatting := h.BasePath + formattingPrefix
	r.Handle(http.MethodGet, formatting+"/declaration", h.getFormattingDeclaration)
	r.Handle(http.MethodGet, formatting+"/{operation}/attributes", h.listFormattingAttributes)
	r.Handle(http.MethodPost, formatting+"/validateProfile", h.validateFormattingProfile)

	signing := h.BasePath + contentSigningPrefix
	r.Handle(http.MethodPost, signing+"/computeDtbs", h.computeDtbs)
	r.Handle(http.MethodPost, signing+"/embedSignatureValue", h.embedSignatureValue)
	r.Handle(http.MethodPost, signing+"/computeSignatureTimestampImprint", h.computeSignatureTimestampImprint)
	r.Handle(http.MethodPost, signing+"/embedSignatureTimestamp", h.embedSignatureTimestamp)
	r.Handle(http.MethodPost, signing+"/computeArchiveTimestampImprint", h.computeArchiveTimestampImprint)
	r.Handle(http.MethodPost, signing+"/embedArchiveTimestamp", h.embedArchiveTimestamp)
	r.Handle(http.MethodPost, signing+"/extendToLevel", h.extendToLevel)
	r.Handle(http.MethodPost, signing+"/extendToLevel/status", h.getExtendToLevelStatus)
	r.Handle(http.MethodPost, signing+"/extendToLevel/cancel", h.cancelExtendToLevel)
}
