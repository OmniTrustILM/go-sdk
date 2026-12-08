package signatureformatting

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/signatureformatting/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

// handle decodes the body into In, runs check, then call, and writes the
// answer. A call that returns neither a response nor an error is a 500.
func handle[In, Out any](h *Handler, w http.ResponseWriter, r *http.Request, event string,
	check func(*In) error, call func(context.Context, *In) (*Out, error)) {
	var in In
	err := h.decode(w, r, &in)
	if err == nil {
		err = check(&in)
	}
	if err != nil {
		h.reply(w, r, event, nil, err)
		return
	}
	out, err := call(r.Context(), &in)
	if out == nil && err == nil {
		err = errNilResponse
	}
	h.reply(w, r, event, out, err)
}

func (h *Handler) getFormattingDeclaration(w http.ResponseWriter, r *http.Request) {
	h.reply(w, r, "content_signing_declaration", mdl.NewSignatureFormattingDeclaration([]Family{h.decl.family}), nil)
}

const familyParameter = "family"

func (h *Handler) listFormattingAttributes(w http.ResponseWriter, r *http.Request) {
	op, err := mdl.NewSignatureFormattingOperationFromValue(r.PathValue("operation"))
	if err != nil {
		h.reply(w, r, "content_signing_attributes", nil, shared.BadRequest("BAD_REQUEST", "unknown operation %q", r.PathValue("operation")))
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		h.reply(w, r, "content_signing_attributes", nil, ValidationFailed("query string cannot be parsed").WithCause(err))
		return
	}
	if !query.Has(familyParameter) {
		h.reply(w, r, "content_signing_attributes", nil, shared.BadRequest("BAD_REQUEST", "query parameter %q is required", familyParameter))
		return
	}
	if err := h.checkFamilyOnly(query.Get(familyParameter)); err != nil {
		h.reply(w, r, "content_signing_attributes", nil, err)
		return
	}
	a := h.decl.attributesOf(*op)
	h.reply(w, r, "content_signing_attributes", mdl.NewSignatureFormattingAttributes(
		shared.EnsureSlice(a.SigningProfile), shared.EnsureSlice(a.SigningRequest)), nil)
}

func (h *Handler) validateFormattingProfile(w http.ResponseWriter, r *http.Request) {
	handle(h, w, r, "content_signing_validate_profile",
		func(in *mdl.ValidateSigningProfileRequest) error { return h.checkFamilyOnly(in.Family) },
		func(ctx context.Context, in *mdl.ValidateSigningProfileRequest) (*mdl.ValidateSigningProfileResponse, error) {
			if h.validator == nil {
				return mdl.NewValidateSigningProfileResponse([]mdl.SigningProfileAttributeError{}, h.decl.family.TransferModes), nil
			}
			out, err := h.validator.ValidateProfile(ctx, in)
			if out == nil || err != nil {
				return out, err
			}
			return h.completeValidation(*out)
		})
}

// completeValidation fills what a validator may leave out: an empty error
// list, and the family's transfer modes when the profile is valid and the
// validator names none. A mode the family does not declare is a provider bug.
func (h *Handler) completeValidation(out mdl.ValidateSigningProfileResponse) (*mdl.ValidateSigningProfileResponse, error) {
	out.Errors = shared.EnsureSlice(out.Errors)
	if len(out.TransferModes) == 0 && len(out.Errors) == 0 {
		out.TransferModes = h.decl.family.TransferModes
	}
	for _, m := range out.TransferModes {
		if !slices.Contains(h.decl.family.TransferModes, m) {
			return nil, fmt.Errorf("profile validator returned transfer mode %q, which the family does not declare", m)
		}
	}
	out.TransferModes = shared.EnsureSlice(out.TransferModes)
	return &out, nil
}

func (h *Handler) computeDtbs(w http.ResponseWriter, r *http.Request) {
	handle(h, w, r, "content_signing_compute_dtbs", h.checkComputeDtbs, h.provider.ComputeDtbs)
}

func (h *Handler) embedSignatureValue(w http.ResponseWriter, r *http.Request) {
	handle(h, w, r, "content_signing_embed_signature_value", h.checkEmbedSignatureValue, h.provider.EmbedSignatureValue)
}

func (h *Handler) checkSignedDocument(in *mdl.SignedDocumentRequest) error {
	return h.checkSigned(in.Family, in.SignedDocument, in.DetachedContent)
}

func (h *Handler) checkEmbedTimestamp(in *mdl.EmbedTimestampRequest) error {
	return h.checkSigned(in.Family, in.SignedDocument, in.DetachedContent, text("timestampToken", in.TimestampToken))
}

func (h *Handler) computeSignatureTimestampImprint(w http.ResponseWriter, r *http.Request) {
	handle(h, w, r, "content_signing_compute_signature_timestamp_imprint", h.checkSignedDocument,
		func(ctx context.Context, in *mdl.SignedDocumentRequest) (*mdl.TimestampImprintResponse, error) {
			if h.sigStamp == nil {
				return nil, h.unsupportedLevel(mdl.SIGNATURELEVEL_TIMESTAMPED)
			}
			return h.sigStamp.ComputeSignatureTimestampImprint(ctx, in)
		})
}

func (h *Handler) embedSignatureTimestamp(w http.ResponseWriter, r *http.Request) {
	handle(h, w, r, "content_signing_embed_signature_timestamp", h.checkEmbedTimestamp,
		func(ctx context.Context, in *mdl.EmbedTimestampRequest) (*mdl.SignedDocumentResponse, error) {
			if h.sigStamp == nil {
				return nil, h.unsupportedLevel(mdl.SIGNATURELEVEL_TIMESTAMPED)
			}
			return h.sigStamp.EmbedSignatureTimestamp(ctx, in)
		})
}

func (h *Handler) reply(w http.ResponseWriter, r *http.Request, event string, out any, err error) {
	shared.EmitEvent(r.Context(), event, err)
	if err != nil {
		shared.RenderError(w, r, err)
		return
	}
	if werr := shared.WriteJSON(w, http.StatusOK, out); werr != nil {
		h.LoggerFor(r).Error("write content signing response", "err", werr, "event", event)
	}
}
