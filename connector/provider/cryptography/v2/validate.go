package cryptography

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/cryptography/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

// The spec declares minItems, uniqueItems, minLength, maxLength, minimum and
// maximum on its schemas, and the Java DTOs add cross-field @AssertTrue rules.
// The openapi-generator Go template drops all of them, so this file hand-writes
// the checks; a generator-level pass like the one tools/fixoneof does for pins
// is where they eventually belong.
//
// Checks that need crypto knowledge or connector-specific attribute equality
// are delegated to the Provider methods and documented there.

// maxIdempotencyKeyLen mirrors the spec's maxLength: 256 on keyCreationId and
// keyImportId. JSON Schema maxLength counts code points, so the check counts
// runes; Java's @Size counts UTF-16 code units, so Core may still reject
// supplementary-plane ids.
const maxIdempotencyKeyLen = 256

// maxRandomDataLength mirrors RandomDataRequestV2Dto.length's documented 1 MiB
// cap, which the generated DTO does not enforce.
const maxRandomDataLength = 1048576

// maxKeyPage mirrors the spec's maximum on ListKeysRequestV2Dto.limit.
const maxKeyPage = 1000

// maxResolvedKeys mirrors the spec's maximum on ResolveKeysRequestV2Dto.keys.
const maxResolvedKeys = 1000

// maxDiagnosticCodePoints mirrors the spec's maxLength on a key entry's
// diagnostic.
const maxDiagnosticCodePoints = 1000

// errValidationFailed renders 422 VALIDATION_FAILED. msg must be a %-free
// literal naming the violated rule: shared.Invalid is printf-style, and echoing
// request content into an error body discloses information.
func errValidationFailed(msg string) *shared.Error {
	return shared.Invalid("VALIDATION_FAILED", "%s", msg)
}

// errResponseShape renders 500 for a response body the contract forbids and
// Core would reject. msg follows errValidationFailed's literal rule.
func errResponseShape(msg string) *shared.Error {
	return shared.Internal("INTERNAL_SERVER_ERROR", "provider response violates the contract: %s", msg)
}

// validateExecutionMode rejects a missing mode with 422 VALIDATION_FAILED and an
// unknown one with 400 BAD_REQUEST, the codes the contract documents.
//
// shared.DecodeJSON already rejects both cases before the handler runs (the
// generated OperationExecutionMode.UnmarshalJSON answers unknown values with
// 400 INVALID_JSON), so this guard is a backstop; validate_test.go exercises
// it directly.
func validateExecutionMode(m mdl.OperationExecutionMode) error {
	switch m {
	case mdl.OPERATIONEXECUTIONMODE_SYNCHRONOUS, mdl.OPERATIONEXECUTIONMODE_ASYNCHRONOUS:
		return nil
	case "":
		return errValidationFailed("executionMode is required")
	default:
		return shared.BadRequest("BAD_REQUEST", "executionMode must be synchronous or asynchronous")
	}
}

// validateModeNotSwitched enforces that a synchronous request renders 200 and
// an asynchronous one 202. Core's OperationResponseValidator requires both
// directions, so a switched mode is a provider bug; a connector that cannot
// execute asynchronously must leave FEATUREFLAG_ASYNCHRONOUS unadvertised.
func validateModeNotSwitched(mode mdl.OperationExecutionMode, accepted bool, what string) error {
	if accepted && mode == mdl.OPERATIONEXECUTIONMODE_SYNCHRONOUS {
		return errResponseShape(what + " requested synchronously must not be accepted for asynchronous execution")
	}
	if !accepted && mode == mdl.OPERATIONEXECUTIONMODE_ASYNCHRONOUS {
		return errResponseShape(what + " requested asynchronously must be accepted for asynchronous execution")
	}
	return nil
}

// validateIdempotencyKey enforces the contract's @NotBlank and
// @Size(max = 256) on keyCreationId and keyImportId. field names the id in
// the error message.
func validateIdempotencyKey(id, field string) error {
	if strings.TrimSpace(id) == "" {
		return errValidationFailed(field + " is required and must not be blank")
	}
	if utf8.RuneCountInString(id) > maxIdempotencyKeyLen {
		return errValidationFailed(field + " must not exceed 256 characters")
	}
	return nil
}

// canonicalUUID is keyReference's @Pattern, anchored as Java matches it.
var canonicalUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// validateKeyReference enforces the import's @NotBlank and @Pattern on
// keyReference.
func validateKeyReference(reference string) error {
	if strings.TrimSpace(reference) == "" {
		return errValidationFailed("keyReference is required")
	}
	return validateOptionalKeyReference(&reference)
}

// validateOptionalKeyReference enforces the export's @Pattern on keyReference,
// which the request may leave out.
func validateOptionalKeyReference(reference *string) error {
	if reference != nil && !canonicalUUID.MatchString(*reference) {
		return errValidationFailed("keyReference must be a canonical UUID")
	}
	return nil
}

// validatePassphrase enforces @NotBlank on a key transfer's passphrase.
func validatePassphrase(passphrase string) error {
	if strings.TrimSpace(passphrase) == "" {
		return errValidationFailed("passphrase is required")
	}
	return nil
}

// validateRequestMaterial refuses material that is not base64 as an
// unreadable body, and an envelope outside the pinned profile as a field
// validation failure, as the contract states.
func validateRequestMaterial(material mdl.EncryptedKeyMaterialV2Dto) error {
	_, err := readEnvelope(material)
	return err
}

// validateUniqueIdentifiers enforces the contract's @UniqueIdentifiers on a
// batch list. field names the list in the error message.
func validateUniqueIdentifiers(ids []string, field string) error {
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			return errValidationFailed(field + " identifiers must be unique within a batch")
		}
		seen[id] = struct{}{}
	}
	return nil
}

// validateNonEmptyBatch enforces the contract's minItems: 1, which the generated
// DTOs do not. field names the list in the error message.
func validateNonEmptyBatch(n int, field string) error {
	if n == 0 {
		return errValidationFailed(field + " must not be empty")
	}
	return nil
}

// firstError returns the first non-nil error in errs, so a handler states its
// request guards as one ordered list. All arguments are evaluated eagerly; the
// guards are pure and cheap, and none depends on an earlier one.
func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// sameMultiset reports whether got is a permutation of want, so duplicates on
// either side are detected without a preceding uniqueness guard.
func sameMultiset(want, got []string) bool {
	if len(want) != len(got) {
		return false
	}
	counts := make(map[string]int, len(want))
	for _, id := range want {
		counts[id]++
	}
	for _, id := range got {
		counts[id]--
		if counts[id] < 0 {
			return false
		}
	}
	return true
}

// validateIdentifiersMatch enforces that two batch lists carry the same
// identifiers, such as verify's signatures against its signed data.
func validateIdentifiersMatch(want, got []string, field string) error {
	if !sameMultiset(want, got) {
		return errValidationFailed(field + " identifiers must match the request data identifiers")
	}
	return nil
}

// dataDigestSizes maps each signature algorithm data digest signing is
// defined for to the length of the digest it fixes. The handler checks it so
// no connector keeps its own copy, and a missed check fails silently: ECDSA
// truncates a longer input to the curve size and signs what is left.
var dataDigestSizes = map[SignatureAlgorithm]int{
	SignatureAlgorithmSHA256WithRSA:    32,
	SignatureAlgorithmSHA384WithRSA:    48,
	SignatureAlgorithmSHA512WithRSA:    64,
	SignatureAlgorithmSHA256WithRSAPSS: 32,
	SignatureAlgorithmSHA384WithRSAPSS: 48,
	SignatureAlgorithmSHA512WithRSAPSS: 64,
	SignatureAlgorithmSHA256WithECDSA:  32,
	SignatureAlgorithmSHA384WithECDSA:  48,
	SignatureAlgorithmSHA512WithECDSA:  64,
}

var errDataDigestAlgorithmUndefined = shared.Invalid("PARAMETER_UNSUPPORTED", "data digest signing is not defined for the selected signature algorithm")

// validateDataDigestRequest enforces the two rules data digest signing adds: the
// selected algorithm is one the mode is defined for, and every item decodes to
// a digest of the length that algorithm fixes.
func validateDataDigestRequest(req *mdl.SignDataRequestV2Dto) error {
	algorithm, err := SelectedSignatureAlgorithm(req.SignatureAttributes)
	if err != nil {
		return err
	}
	size, ok := dataDigestSizes[algorithm]
	if !ok {
		return errDataDigestAlgorithmUndefined
	}
	for _, item := range req.Data {
		digest, err := base64.StdEncoding.DecodeString(item.Data)
		if err != nil || len(digest) != size {
			return errValidationFailed("data entries must be " + strconv.Itoa(size) + "-byte digests for " + string(algorithm))
		}
	}
	return nil
}

// validateBatchItems enforces @NotBlank on each item's identifier and @NotEmpty
// on its data. ids and data are paired projections of one list, so unequal
// lengths are rejected instead of indexed.
func validateBatchItems(ids []string, data []string, field string) error {
	if len(ids) != len(data) {
		return errValidationFailed(field + " entries are malformed")
	}
	for i, id := range ids {
		if strings.TrimSpace(id) == "" {
			return errValidationFailed(field + " identifiers must not be blank")
		}
		if data[i] == "" {
			return errValidationFailed(field + " entries must not carry empty data")
		}
	}
	return nil
}

// validateResponseIdentifiers enforces that a batch response covers exactly the
// request's identifiers, with no duplicates, as Core requires.
func validateResponseIdentifiers(want, got []string, what string) error {
	seen := make(map[string]struct{}, len(got))
	for _, id := range got {
		if _, dup := seen[id]; dup {
			return errResponseShape(what + " response identifiers must be unique")
		}
		seen[id] = struct{}{}
	}
	if !sameMultiset(want, got) {
		return errResponseShape(what + " response identifiers must match the request identifiers")
	}
	return nil
}

// validateResponse rejects a nil response, which would serialize as a 200 with
// a null body, runs check against it, and finally probes that the response
// encodes at all.
func validateResponse[T any](out *T, check func(*T) error) error {
	if out == nil {
		return ErrNilResponse
	}
	if err := check(out); err != nil {
		return err
	}
	return validateEncodable(out)
}

// validateEncodable marshals v and rejects anything encoding/json refuses: an
// unset oneOf wrapper at any depth (the generated MarshalJSON returns
// (nil, nil)), or a NaN or func in an AdditionalProperties map.
// shared.WriteJSON commits the status before encoding, so without this probe
// such a response reaches Core as a 2xx with an empty body.
func validateEncodable(v any) error {
	if _, err := json.Marshal(v); err != nil {
		return errResponseShape("response cannot be encoded as JSON").WithCause(err)
	}
	return nil
}

// validateKnownEnums enforces that every element of a response enum list is a
// member of its enum; the generated types are bare strings.
func validateKnownEnums[T interface{ IsValid() bool }](values []T, what string) error {
	for _, v := range values {
		if !v.IsValid() {
			return errResponseShape(what + " must contain only known values")
		}
	}
	return nil
}

// validateTokenStatus enforces that the response carries a known status; the
// field is tagged without omitempty, so a zero value would ship as "".
func validateTokenStatus(out *mdl.TokenStatusResponseV2Dto) error {
	if !out.Status.IsValid() {
		return errResponseShape("token status must be a known token status")
	}
	return nil
}

// validateMetadataElements enforces that every MetadataAttribute populates
// exactly one oneOf arm, naming the offending list. validateEncodable catches
// the same defect anywhere else in the tree with a generic message.
func validateMetadataElements(as []mdl.MetadataAttribute, field string) error {
	for _, a := range as {
		if (a.MetadataAttributeV2 == nil) == (a.MetadataAttributeV3 == nil) {
			return errResponseShape(field + " entries must populate exactly one metadata attribute variant")
		}
	}
	return nil
}

// validateRequestAttributes enforces that every RequestAttribute populates
// exactly one oneOf arm, states that arm's version and names its definition.
// The encoder writes V2 when both arms are set, Core picks the variant by
// version, and it leaves out a value whose UUID and name match no definition.
func validateRequestAttributes(as []mdl.RequestAttribute, field string) error {
	for _, a := range as {
		switch {
		case (a.RequestAttributeV2 == nil) == (a.RequestAttributeV3 == nil):
			return errResponseShape(field + " entries must populate exactly one request attribute variant")
		case a.RequestAttributeV2 != nil && a.RequestAttributeV2.Version != mdl.ATTRIBUTEVERSION_V2,
			a.RequestAttributeV3 != nil && a.RequestAttributeV3.Version != mdl.ATTRIBUTEVERSION_V3:
			return errResponseShape(field + " entries must state the version of their variant")
		case !namesItsDefinition(a):
			return errResponseShape(field + " entries must carry their definition's UUID and name")
		}
	}
	return nil
}

func namesItsDefinition(a mdl.RequestAttribute) bool {
	if a.RequestAttributeV2 != nil {
		return isDefinitionReference(a.RequestAttributeV2.Uuid, a.RequestAttributeV2.Name)
	}
	return isDefinitionReference(a.RequestAttributeV3.Uuid, a.RequestAttributeV3.Name)
}

func isDefinitionReference(id, name string) bool {
	_, err := uuid.Parse(id)
	return err == nil && strings.TrimSpace(name) != ""
}

// validateResponseBatch adds @NotEmpty on each item's data to
// validateResponseIdentifiers.
func validateResponseBatch(want, got, data []string, what string) error {
	if err := validateResponseIdentifiers(want, got, what); err != nil {
		return err
	}
	for _, d := range data {
		if d == "" {
			return errResponseShape(what + " response entries must not carry empty data")
		}
	}
	return nil
}

// validateResponseItemIdentifiers enforces @NotBlank and @UniqueIdentifiers on
// the sign-status response, which has no request identifiers to correlate with.
func validateResponseItemIdentifiers(ids []string, what string) error {
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			return errResponseShape(what + " response identifiers must not be blank")
		}
		if _, dup := seen[id]; dup {
			return errResponseShape(what + " response identifiers must be unique")
		}
		seen[id] = struct{}{}
	}
	return nil
}

// validateRandomDataPayload enforces that the response decodes to exactly the
// requested number of bytes, as Core checks. The decode is what makes the byte
// count knowable; it requires standard padded base64, the encoding Java emits.
// Sign, encrypt and decrypt payloads are not decoded here; Core decodes them.
func validateRandomDataPayload(data string, want int32) error {
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return errResponseShape("random data must be valid base64")
	}
	if int64(len(raw)) != int64(want) {
		return errResponseShape("random data length must match the requested length")
	}
	return nil
}

// validateRequestedKeyRequestType enforces that a key-creation response names
// the key request type the caller asked for, as Core requires.
func validateRequestedKeyRequestType(got, want mdl.KeyRequestType) error {
	if got != want {
		return errResponseShape("keyRequestType must match the requested key request type")
	}
	return nil
}

// keyCreationRequestType reports the key request type of the populated arm,
// independently of its discriminator. Empty when no arm is populated.
func keyCreationRequestType(out *mdl.KeyCreationResponse) mdl.KeyRequestType {
	if out.SecretKeyDataResponseV2Dto != nil {
		return mdl.KEYREQUESTTYPE_SECRET
	}
	if out.KeyPairDataResponseV2Dto != nil {
		return mdl.KEYREQUESTTYPE_KEY_PAIR
	}
	return ""
}

// validateRandomDataLength enforces that RandomDataRequestV2Dto.length is
// positive and does not exceed the spec's documented 1 MiB cap.
func validateRandomDataLength(length int32) error {
	if length <= 0 {
		return errValidationFailed("length must be positive")
	}
	if length > maxRandomDataLength {
		return errValidationFailed("length must not exceed 1048576 bytes")
	}
	return nil
}

// validateExecutionShape enforces the mode-dependent shape the contract
// expresses as Jakarta validation groups: a 202 carries a non-empty tracking
// handle and no payload, a 200 the payload and no handle.
//
// hasPayload means "any fragment" for accepted and "complete payload" for
// synchronous, which coincide only for a single payload field as in
// SignDataResponseV2Dto; see validateKeyCreationShape for the multi-field case.
//
// The spec text for SignDataResponseV2Dto states only the accepted direction,
// but the Java DTO carries @Null on operationMeta for the synchronous group, so
// Core rejects a synchronous signing response with a handle too.
func validateExecutionShape(accepted, hasMeta, hasPayload bool, what string) error {
	if accepted {
		if !hasMeta {
			return errResponseShape(what + " accepted for asynchronous execution must carry operationMeta")
		}
		if hasPayload {
			return errResponseShape(what + " accepted for asynchronous execution must not carry a result payload")
		}
		return nil
	}
	if hasMeta {
		return errResponseShape(what + " completed synchronously must not carry operationMeta")
	}
	if !hasPayload {
		return errResponseShape(what + " completed synchronously must carry a result payload")
	}
	return nil
}

// validateStatusReason enforces that a non-blank reason accompanies failed and
// cancelled and is absent otherwise. reason is a pointer because the rule turns
// on presence. Use validateStatusShape for DTOs that also carry a result.
func validateStatusReason(status mdl.OperationStatus, reason *string) error {
	switch status {
	case mdl.OPERATIONSTATUS_FAILED, mdl.OPERATIONSTATUS_CANCELLED:
		if reason == nil || strings.TrimSpace(*reason) == "" {
			return errResponseShape("reason is required when status is failed or cancelled")
		}
	case mdl.OPERATIONSTATUS_IN_PROGRESS, mdl.OPERATIONSTATUS_COMPLETED:
		if reason != nil {
			return errResponseShape("reason must be absent unless status is failed or cancelled")
		}
	default:
		return errResponseShape("unknown operation status")
	}
	return nil
}

// validateStatusShape adds to validateStatusReason that a result is present
// exactly when the status is completed.
func validateStatusShape(status mdl.OperationStatus, reason *string, hasResult bool) error {
	if err := validateStatusReason(status, reason); err != nil {
		return err
	}
	switch status {
	case mdl.OPERATIONSTATUS_FAILED, mdl.OPERATIONSTATUS_CANCELLED, mdl.OPERATIONSTATUS_IN_PROGRESS:
		if hasResult {
			return errResponseShape("result must be absent unless status is completed")
		}
	case mdl.OPERATIONSTATUS_COMPLETED:
		if !hasResult {
			return errResponseShape("result is required when status is completed")
		}
	}
	return nil
}

// validateDestroyShape enforces the operationMeta rule alone, as
// KeyOperationResponseV2Dto has no payload field: required and non-empty on
// 202, absent on 200.
func validateDestroyShape(accepted, hasMeta bool) error {
	if accepted && !hasMeta {
		return errResponseShape("key destruction accepted for asynchronous execution must carry operationMeta")
	}
	if !accepted && hasMeta {
		return errResponseShape("key destruction completed synchronously must not carry operationMeta")
	}
	return nil
}

// validateKeyCreationShape is createKey's mode-dependent response guard. The
// payload spans several fields, so the accepted branch rejects any fragment
// (keyCreationHasPayload) while the synchronous branch requires a complete
// payload (validateKeyCreationPayload). A completed result nested in a status
// response is held to the synchronous rules by validateKeyCreationStatusShape.
func validateKeyCreationShape(accepted bool, out *mdl.KeyCreationResponse) error {
	return validateKeyResultShape(accepted, out, "key creation")
}

// validateKeyResultShape holds validateKeyCreationShape's rules for any
// operation answered with a created-key result, a key import too. what names
// the operation in the messages.
func validateKeyResultShape(accepted bool, out *mdl.KeyCreationResponse, what string) error {
	if err := validateKeyCreationCommon(out); err != nil {
		return err
	}
	if accepted {
		if !keyCreationHasMeta(out) {
			return errResponseShape(what + " accepted for asynchronous execution must carry operationMeta")
		}
		if keyCreationHasPayload(out) {
			return errResponseShape(what + " accepted for asynchronous execution must not carry a result payload")
		}
		return nil
	}
	return validateSynchronousKeyCreation(out, what+" completed synchronously")
}

// validateKeyCreationCommon holds the mode-independent rules: exactly one
// populated arm, a matching discriminator, and marshallable metadata elements.
func validateKeyCreationCommon(out *mdl.KeyCreationResponse) error {
	if err := validateSingleKeyCreationArm(out); err != nil {
		return err
	}
	if err := validateKeyRequestType(keyCreationDiscriminator(out)); err != nil {
		return err
	}
	return validateKeyCreationMetadata(out)
}

// validateSynchronousKeyCreation enforces the 200 branch: no tracking handle
// and a complete payload. subject names the payload in the messages.
func validateSynchronousKeyCreation(out *mdl.KeyCreationResponse, subject string) error {
	if keyCreationHasMeta(out) {
		return errResponseShape(subject + " must not carry operationMeta")
	}
	return validateKeyCreationPayload(out, subject)
}

// validateKeyCreationMetadata applies validateMetadataElements to every
// metadata list the populated arm carries, the key descriptors' included.
func validateKeyCreationMetadata(out *mdl.KeyCreationResponse) error {
	if v := out.SecretKeyDataResponseV2Dto; v != nil {
		if err := firstError(
			validateMetadataElements(v.OperationMeta, "operationMeta"),
			validateMetadataElements(v.KeyMeta, "keyMeta"),
		); err != nil {
			return err
		}
		if v.KeyData != nil {
			return validateMetadataElements(v.KeyData.Metadata, keyDataMetadataField)
		}
		return nil
	}
	if v := out.KeyPairDataResponseV2Dto; v != nil {
		if err := firstError(
			validateMetadataElements(v.OperationMeta, "operationMeta"),
			validateMetadataElements(v.KeyPairMeta, "keyPairMeta"),
		); err != nil {
			return err
		}
		return validateKeyHalvesMetadata(v.PublicKeyData, v.PrivateKeyData)
	}
	return nil
}

// validateKeyHalvesMetadata applies validateMetadataElements to a key pair's
// halves, whose metadata later requests send back.
func validateKeyHalvesMetadata(public *mdl.PublicKeyDataResponseV2Dto, private *mdl.PrivateKeyDataResponseV2Dto) error {
	if public != nil {
		if err := firstError(
			validateMetadataElements(public.KeyMeta, "publicKeyData.keyMeta"),
			validateMetadataElements(public.KeyData.Metadata, "publicKeyData.keyData.metadata"),
		); err != nil {
			return err
		}
	}
	if private != nil {
		return firstError(
			validateMetadataElements(private.KeyMeta, "privateKeyData.keyMeta"),
			validateMetadataElements(private.KeyData.Metadata, "privateKeyData.keyData.metadata"),
		)
	}
	return nil
}

// keyCreationHasPayload reports whether the populated arm carries any fragment
// of a created-key result, which a 202 must not.
func keyCreationHasPayload(out *mdl.KeyCreationResponse) bool {
	if v := out.SecretKeyDataResponseV2Dto; v != nil {
		return v.KeyData != nil || len(v.KeyMeta) > 0
	}
	if v := out.KeyPairDataResponseV2Dto; v != nil {
		return v.PublicKeyData != nil || v.PrivateKeyData != nil || len(v.KeyPairMeta) > 0
	}
	return false
}

// validateKeyCreationPayload enforces the 200 branch's payload: every required
// fragment with a usable descriptor behind it. Core rejects an empty nested DTO.
func validateKeyCreationPayload(out *mdl.KeyCreationResponse, subject string) error {
	if v := out.SecretKeyDataResponseV2Dto; v != nil {
		if v.KeyData == nil || len(v.KeyMeta) == 0 {
			return errIncompleteKeyPayload(subject)
		}
		return validateSecretDescriptor(v.KeyData, "keyData")
	}
	if v := out.KeyPairDataResponseV2Dto; v != nil {
		if v.PublicKeyData == nil || v.PrivateKeyData == nil || len(v.KeyPairMeta) == 0 {
			return errIncompleteKeyPayload(subject)
		}
		return validateKeyPairPayload(v, subject)
	}
	return errIncompleteKeyPayload(subject)
}

func errIncompleteKeyPayload(subject string) error {
	return errResponseShape(subject + " must carry a result payload")
}

// The spec pins each key descriptor's type, and tools/fixoneof enforces the pin
// in the generated MarshalJSON, which fails after the 2xx status is on the wire.
const (
	keyTypeSecret  = "Secret"
	keyTypePublic  = "Public"
	keyTypePrivate = "Private"
)

// keyDataMetadataField and privateKeyDataField name key descriptor fields in guard messages.
const (
	keyDataMetadataField = "keyData.metadata"
	privateKeyDataField  = "privateKeyData.keyData"
)

func validateKeyPairPayload(v *mdl.KeyPairDataResponseV2Dto, subject string) error {
	if len(v.PublicKeyData.KeyMeta) == 0 || len(v.PrivateKeyData.KeyMeta) == 0 {
		return errIncompleteKeyPayload(subject)
	}
	priv := &v.PrivateKeyData.KeyData
	if err := validatePrivateDescriptor(priv, privateKeyDataField); err != nil {
		return err
	}
	return validatePublicHalf(&v.PublicKeyData.KeyData, priv.Algorithm)
}

// validatePublicHalf holds a public key descriptor to its SPKI and to its
// private key's algorithm.
func validatePublicHalf(pub *mdl.PublicKeyDataV2Dto, privateAlgorithm mdl.KeyAlgorithm) error {
	if err := validateKeyDescriptor(pub.Type, keyTypePublic, pub.Algorithm, "publicKeyData.keyData"); err != nil {
		return err
	}
	if pub.PublicKeySpki == "" {
		return errResponseShape("publicKeyData.keyData must carry publicKeySpki")
	}
	if pub.Algorithm != privateAlgorithm {
		return errResponseShape("public and private key algorithms must match")
	}
	return nil
}

func validateKeyDescriptor(keyType, wantType string, algorithm mdl.KeyAlgorithm, field string) error {
	if keyType != wantType {
		return errResponseShape(field + " must carry key type " + wantType)
	}
	if !algorithm.IsValid() {
		return errResponseShape(field + " must carry a known key algorithm")
	}
	return validateAlgorithmFamily(wantType, algorithm, field)
}

// keyCreationHasMeta reports whether the populated arm carries an operationMeta
// tracking handle.
func keyCreationHasMeta(out *mdl.KeyCreationResponse) bool {
	if v := out.SecretKeyDataResponseV2Dto; v != nil {
		return len(v.OperationMeta) > 0
	}
	if v := out.KeyPairDataResponseV2Dto; v != nil {
		return len(v.OperationMeta) > 0
	}
	return false
}

// validateKeyRequestType enforces the discriminator both key-creation oneOf
// wrappers are resolved by. The field is tagged without omitempty, so an unset
// or mismatched value leaves Core unable to pick a variant. want is "" when no
// arm is populated, which the payload and status guards report themselves.
func validateKeyRequestType(got, want mdl.KeyRequestType) error {
	if want == "" {
		return nil
	}
	if got == "" {
		return errResponseShape("keyRequestType is required on the populated key data variant")
	}
	if got != want {
		return errResponseShape("keyRequestType must match the populated key data variant")
	}
	return nil
}

// validateSingleKeyCreationArm rejects a wrapper with more than one arm
// populated: the generated MarshalJSON serializes the key-pair arm first while
// the helpers here inspect the secret arm first, so the wire would carry an
// unchecked arm. Zero arms are reported by the payload guards.
func validateSingleKeyCreationArm(out *mdl.KeyCreationResponse) error {
	if out.SecretKeyDataResponseV2Dto != nil && out.KeyPairDataResponseV2Dto != nil {
		return errResponseShape("exactly one key data variant may be populated")
	}
	return nil
}

// validateSingleKeyCreationStatusArm is validateSingleKeyCreationArm's
// counterpart for the status wrapper, whose generated MarshalJSON has the same
// key-pair-first ordering.
func validateSingleKeyCreationStatusArm(out *mdl.KeyCreationStatusResponse) error {
	if out.SecretKeyOperationStatusResponseV2Dto != nil && out.KeyPairOperationStatusResponseV2Dto != nil {
		return errResponseShape("exactly one key status variant may be populated")
	}
	return nil
}

// keyCreationDiscriminator reports the keyRequestType the populated arm carries
// and the value it must carry. Both are "" when neither arm is set.
func keyCreationDiscriminator(out *mdl.KeyCreationResponse) (got, want mdl.KeyRequestType) {
	if v := out.SecretKeyDataResponseV2Dto; v != nil {
		return v.KeyRequestType, mdl.KEYREQUESTTYPE_SECRET
	}
	if v := out.KeyPairDataResponseV2Dto; v != nil {
		return v.KeyRequestType, mdl.KEYREQUESTTYPE_KEY_PAIR
	}
	return "", ""
}

// keyCreationStatusDiscriminator is keyCreationDiscriminator's counterpart
// for the status wrapper, whose two arms carry the same required
// discriminator.
func keyCreationStatusDiscriminator(out *mdl.KeyCreationStatusResponse) (got, want mdl.KeyRequestType) {
	if v := out.SecretKeyOperationStatusResponseV2Dto; v != nil {
		return v.KeyRequestType, mdl.KEYREQUESTTYPE_SECRET
	}
	if v := out.KeyPairOperationStatusResponseV2Dto; v != nil {
		return v.KeyRequestType, mdl.KEYREQUESTTYPE_KEY_PAIR
	}
	return "", ""
}

func signHasPayload(out *mdl.SignDataResponseV2Dto) bool {
	return len(out.Signatures) > 0
}

// validateSignatureResultItem enforces the status/reason rule per item and a
// non-empty signature on a completed one.
func validateSignatureResultItem(item mdl.SignatureResultItemV2Dto) error {
	if err := validateStatusShape(item.Status, item.Reason, item.Signature != nil); err != nil {
		return err
	}
	if item.Status == mdl.OPERATIONSTATUS_COMPLETED && *item.Signature == "" {
		return errResponseShape("signature must not be empty when status is completed")
	}
	return nil
}

// validateSignStatusShape is signDataStatus's response guard. minItems: 1 is
// checked first because an empty array would skip the per-item loop; there is
// no top-level status, so each item is checked on its own.
func validateSignStatusShape(out *mdl.SignOperationStatusResponseV2Dto) error {
	if len(out.Items) == 0 {
		return errResponseShape("items must not be empty")
	}
	if err := validateResponseItemIdentifiers(signatureResultIdentifiers(out.Items), "sign status"); err != nil {
		return err
	}
	for _, item := range out.Items {
		if err := validateSignatureResultItem(item); err != nil {
			return err
		}
	}
	return nil
}

// keyCreationStatusShape extracts status, reason and result presence from the
// populated arm. The caller has already rejected a wrapper with neither arm.
func keyCreationStatusShape(out *mdl.KeyCreationStatusResponse) (status mdl.OperationStatus, reason *string, hasResult bool) {
	if v := out.SecretKeyOperationStatusResponseV2Dto; v != nil {
		return v.Status, v.Reason, v.Result != nil
	}
	if v := out.KeyPairOperationStatusResponseV2Dto; v != nil {
		return v.Status, v.Reason, v.Result != nil
	}
	return "", nil, false
}

// validateKeyCreationStatusShape is createKeyStatus's response guard: exactly
// one populated arm, its discriminator, the status/reason/result rules, and the
// completed result's shape. The result is a full created-key payload, so it is
// held to the synchronous-creation rules; presence alone would admit an
// incomplete payload or a forbidden operationMeta.
func validateKeyCreationStatusShape(out *mdl.KeyCreationStatusResponse) error {
	return validateKeyStatusShape(out, "key creation")
}

// validateKeyImportStatusShape is the import status and result routes'
// response guard.
func validateKeyImportStatusShape(out *mdl.KeyCreationStatusResponse) error {
	return validateKeyStatusShape(out, "key import")
}

// validateKeyStatusShape holds validateKeyCreationStatusShape's rules for any
// operation tracked with a created-key status, a key import too. what names
// the operation in the messages.
func validateKeyStatusShape(out *mdl.KeyCreationStatusResponse, what string) error {
	if err := validateSingleKeyCreationStatusArm(out); err != nil {
		return err
	}
	if err := validateKeyRequestType(keyCreationStatusDiscriminator(out)); err != nil {
		return err
	}
	if out.SecretKeyOperationStatusResponseV2Dto == nil && out.KeyPairOperationStatusResponseV2Dto == nil {
		return errResponseShape("exactly one key status variant must be populated")
	}
	status, reason, hasResult := keyCreationStatusShape(out)
	if err := validateStatusShape(status, reason, hasResult); err != nil {
		return err
	}
	if result := keyCreationStatusResult(out); result != nil {
		if err := validateKeyCreationCommon(result); err != nil {
			return err
		}
		return validateSynchronousKeyCreation(result, "completed "+what+" result")
	}
	return nil
}

// keyCreationStatusResult wraps a completed result in the initial-response
// wrapper so the synchronous-creation rules apply verbatim. Nil unless
// completed.
func keyCreationStatusResult(out *mdl.KeyCreationStatusResponse) *mdl.KeyCreationResponse {
	if v := out.SecretKeyOperationStatusResponseV2Dto; v != nil && v.Result != nil {
		return &mdl.KeyCreationResponse{SecretKeyDataResponseV2Dto: v.Result}
	}
	if v := out.KeyPairOperationStatusResponseV2Dto; v != nil && v.Result != nil {
		return &mdl.KeyCreationResponse{KeyPairDataResponseV2Dto: v.Result}
	}
	return nil
}

// signatureDataIdentifiers extracts each batch element's identifier.
func signatureDataIdentifiers(data []mdl.SignatureDataV2Dto) []string {
	ids := make([]string, len(data))
	for i, d := range data {
		ids[i] = d.Identifier
	}
	return ids
}

// cipherDataIdentifiers extracts each cipher batch element's identifier.
func cipherDataIdentifiers(data []mdl.CipherDataV2Dto) []string {
	ids := make([]string, len(data))
	for i, d := range data {
		ids[i] = d.Identifier
	}
	return ids
}

// verificationIdentifiers extracts each verify response element's identifier.
func verificationIdentifiers(items []mdl.VerificationResponseItemV2Dto) []string {
	ids := make([]string, len(items))
	for i, v := range items {
		ids[i] = v.Identifier
	}
	return ids
}

// signatureDataPayloads extracts each batch element's data.
func signatureDataPayloads(data []mdl.SignatureDataV2Dto) []string {
	out := make([]string, len(data))
	for i, d := range data {
		out[i] = d.Data
	}
	return out
}

// cipherDataPayloads extracts each cipher batch element's data.
func cipherDataPayloads(data []mdl.CipherDataV2Dto) []string {
	out := make([]string, len(data))
	for i, d := range data {
		out[i] = d.Data
	}
	return out
}

// signatureResultIdentifiers extracts each sign-status item's identifier.
func signatureResultIdentifiers(items []mdl.SignatureResultItemV2Dto) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.Identifier
	}
	return out
}

// keyTypeDeclaration is one importable or exportable key type, whichever list
// declared it.
type keyTypeDeclaration struct {
	keyRequestType mdl.KeyRequestType
	algorithms     []mdl.KeyAlgorithm
}

func importableDeclarations(types []mdl.ImportableKeyTypeV2Dto) []keyTypeDeclaration {
	out := make([]keyTypeDeclaration, len(types))
	for i, t := range types {
		out[i] = keyTypeDeclaration{keyRequestType: t.KeyRequestType, algorithms: t.Algorithms}
	}
	return out
}

func exportableDeclarations(types []mdl.ExportableKeyTypeV2Dto) []keyTypeDeclaration {
	out := make([]keyTypeDeclaration, len(types))
	for i, t := range types {
		out[i] = keyTypeDeclaration{keyRequestType: t.KeyRequestType, algorithms: t.Algorithms}
	}
	return out
}

// validateKeyTypeDeclarations enforces what the contract states for a key
// type list: each key request type known and declared once, with at least one
// algorithm, none repeated, and none unknown or Unknown. what names the list
// in the messages.
func validateKeyTypeDeclarations(declarations []keyTypeDeclaration, what string) error {
	seen := make(map[mdl.KeyRequestType]bool, len(declarations))
	for _, declaration := range declarations {
		if !declaration.keyRequestType.IsValid() {
			return errResponseShape(what + " must name known key request types")
		}
		if seen[declaration.keyRequestType] {
			return errResponseShape(what + " must declare each key request type once")
		}
		seen[declaration.keyRequestType] = true
		if err := validateDeclaredAlgorithms(declaration.algorithms, what); err != nil {
			return err
		}
	}
	return nil
}

func validateDeclaredAlgorithms(algorithms []mdl.KeyAlgorithm, what string) error {
	if len(algorithms) == 0 {
		return errResponseShape(what + " must declare at least one algorithm per key type")
	}
	seen := make(map[mdl.KeyAlgorithm]bool, len(algorithms))
	for _, algorithm := range algorithms {
		if !algorithm.IsValid() || algorithm == mdl.KEYALGORITHM_UNKNOWN {
			return errResponseShape(what + " must declare known algorithms other than Unknown")
		}
		if seen[algorithm] {
			return errResponseShape(what + " must not repeat an algorithm")
		}
		seen[algorithm] = true
	}
	return nil
}

// validateExportShape is exportKey's response guard: one descriptor of the
// exported key that Core can check against its record, keyReference echoed
// only when the request carried one, and the envelope within the pinned
// profile.
func validateExportShape(req *mdl.ExportKeyRequestV2Dto, out *mdl.ExportKeyResponseV2Dto) error {
	return firstError(
		validateExportedDescriptor(req.KeyRequestType, &out.KeyData),
		validateExportedKeyReference(req.KeyReference, out.KeyReference),
		validateResponseMaterial(out.Material),
	)
}

// validateExportedDescriptor holds keyData to what the contract accepts: a
// key pair described by its public key, a secret key by its algorithm and
// length, and never a private-key descriptor, which says nothing Core could
// check.
func validateExportedDescriptor(requested mdl.KeyRequestType, keyData *mdl.KeyDataV2) error {
	arms := keyDataArms(keyData)
	switch {
	case arms == 0:
		return errResponseShape("keyData must describe the exported key")
	case arms > 1:
		return errResponseShape("keyData must describe the exported key once")
	case keyData.PrivateKeyDataV2Dto != nil:
		return errResponseShape("keyData must describe either a public key or a secret key")
	case requested == mdl.KEYREQUESTTYPE_KEY_PAIR:
		return validateExportedPublicKey(keyData.PublicKeyDataV2Dto)
	default:
		return validateExportedSecretKey(keyData.SecretKeyDataV2Dto)
	}
}

func keyDataArms(keyData *mdl.KeyDataV2) int {
	arms := 0
	for _, set := range []bool{keyData.PublicKeyDataV2Dto != nil, keyData.SecretKeyDataV2Dto != nil, keyData.PrivateKeyDataV2Dto != nil} {
		if set {
			arms++
		}
	}
	return arms
}

func validateExportedPublicKey(publicKey *mdl.PublicKeyDataV2Dto) error {
	if publicKey == nil {
		return errResponseShape("keyData must describe a key pair by its public key")
	}
	if err := firstError(
		validateKeyDescriptor(publicKey.Type, keyTypePublic, publicKey.Algorithm, "keyData"),
		validateMetadataElements(publicKey.Metadata, keyDataMetadataField),
	); err != nil {
		return err
	}
	if publicKey.PublicKeySpki == "" {
		return errResponseShape("keyData must carry publicKeySpki")
	}
	return nil
}

func validateExportedSecretKey(secretKey *mdl.SecretKeyDataV2Dto) error {
	if secretKey == nil {
		return errResponseShape("keyData must describe a secret key")
	}
	return firstError(
		validateSecretDescriptor(secretKey, "keyData"),
		validateMetadataElements(secretKey.Metadata, keyDataMetadataField),
	)
}

// validateExportedKeyReference holds the echo rule: no keyReference when the
// request carried none, and a canonical UUID when one comes back. Whether it
// is the key's own is Core's check.
func validateExportedKeyReference(requested, answered *string) error {
	if answered == nil {
		return nil
	}
	if requested == nil {
		return errResponseShape("keyReference must be absent when the request carried none")
	}
	if !canonicalUUID.MatchString(*answered) {
		return errResponseShape("keyReference must be a canonical UUID")
	}
	return nil
}

// validateResponseMaterial holds exported material to the pinned profile.
func validateResponseMaterial(material mdl.EncryptedKeyMaterialV2Dto) error {
	der, err := base64.StdEncoding.DecodeString(material.EncryptedPrivateKeyInfo)
	if err != nil {
		return errResponseShape("material must be base64")
	}
	if _, err := parseEnvelope(der); err != nil {
		return errResponseShape(err.Error())
	}
	return nil
}

func validateListKeysRequest(in *mdl.ListKeysRequestV2Dto) error {
	switch {
	case in.Offset < 0:
		return errValidationFailed("offset must not be negative")
	case in.Limit < 1:
		return errValidationFailed("limit must be positive")
	case in.Limit > maxKeyPage:
		return errValidationFailed("limit must not exceed " + strconv.Itoa(maxKeyPage))
	}
	return nil
}

// validateListKeysResponse holds a provider to a full page of the requested
// type: every key the page counts, each as an entry. A page
// past the total is empty, since the token can lose keys between two pages.
func validateListKeysResponse(in *mdl.ListKeysRequestV2Dto, out *mdl.ListKeysResponseV2Dto) error {
	if out.TotalItems < 0 {
		return errResponseShape("totalItems must not be negative")
	}
	remaining := max(0, out.TotalItems-int64(in.Offset))
	if int64(len(out.Items)) != min(int64(in.Limit), remaining) {
		return errResponseShape("key listing must hold every key its page counts")
	}
	for i := range out.Items {
		item := &out.Items[i]
		if item.Status == mdl.KEYENTRYSTATUS_INVALID_HANDLE {
			return errResponseShape("a key listing entry must not have the status invalidHandle, which only a resolution reports")
		}
		if err := validateKeyEntry(in.KeyRequestType, keyEntry{item.Status, item.Diagnostic, item.Key, item.KeyData}); err != nil {
			return err
		}
	}
	return nil
}

func validateResolveKeysRequest(in *mdl.ResolveKeysRequestV2Dto) error {
	if err := validateNonEmptyBatch(len(in.Keys), "keys"); err != nil {
		return err
	}
	if len(in.Keys) > maxResolvedKeys {
		return errValidationFailed("keys must not exceed " + strconv.Itoa(maxResolvedKeys))
	}
	ids := make([]string, len(in.Keys))
	for i, key := range in.Keys {
		if strings.TrimSpace(key.Identifier) == "" {
			return errValidationFailed("keys identifiers must not be blank")
		}
		if len(key.KeyMeta) == 0 {
			return errValidationFailed("keys must not contain an empty handle")
		}
		ids[i] = key.Identifier
	}
	return validateUniqueIdentifiers(ids, "keys")
}

// validateResolveKeysResponse holds a provider to one result per handle, each
// held to its status as a listing entry is.
func validateResolveKeysResponse(in *mdl.ResolveKeysRequestV2Dto, out *mdl.ResolveKeysResponseV2Dto) error {
	requested := make([]string, len(in.Keys))
	for i, key := range in.Keys {
		requested[i] = key.Identifier
	}
	answered := make([]string, len(out.Results))
	for i, result := range out.Results {
		answered[i] = result.Identifier
	}
	if err := validateResponseIdentifiers(requested, answered, "key resolution"); err != nil {
		return err
	}
	for i := range out.Results {
		result := &out.Results[i]
		if err := validateKeyEntry(in.KeyRequestType, keyEntry{result.Status, result.Diagnostic, result.Key, result.KeyData}); err != nil {
			return err
		}
		if result.CreateKeyAttributes != nil && !matchesKey(result.Status) {
			return errResponseShape("createKeyAttributes must be absent when status is notFound or invalidHandle")
		}
		if err := validateRequestAttributes(result.CreateKeyAttributes, "createKeyAttributes"); err != nil {
			return err
		}
	}
	return nil
}

// keyEntry holds the fields of a listing entry or a resolution result that
// validateKeyEntry checks. Their shared StorageName is free display text.
type keyEntry struct {
	status     mdl.KeyEntryStatus
	diagnostic *string
	key        *mdl.ListedKeyV2
	keyData    *mdl.KeyDataV2
}

// validateKeyEntry holds an entry to its status: an available or refused key
// is carried whole and addressable. A matched key the entry cannot carry may
// be described by an optional descriptor.
func validateKeyEntry(requested mdl.KeyRequestType, entry keyEntry) error {
	if !entry.status.IsValid() {
		return errResponseShape("status must be a KeyEntryStatus")
	}
	if entry.diagnostic != nil && utf8.RuneCountInString(*entry.diagnostic) > maxDiagnosticCodePoints {
		return errResponseShape("diagnostic must not exceed " + strconv.Itoa(maxDiagnosticCodePoints) + " code points")
	}
	if (entry.key != nil) != carriesListedKey(entry.status) {
		return errResponseShape("a key entry must carry a key exactly when its status is available or refused")
	}
	if entry.key == nil {
		if entry.keyData != nil && !matchesKey(entry.status) {
			return errResponseShape("keyData must be absent when status is notFound or invalidHandle")
		}
		return validateEntryKeyData(requested, entry.keyData)
	}
	if entry.keyData != nil {
		return errResponseShape("keyData must be absent when key is present")
	}
	handle, err := validateListedKey(requested, entry.key)
	if err != nil {
		return err
	}
	if !unambiguousHandle(handle) {
		return errResponseShape("a listed key's metadata must be an unambiguous handle")
	}
	return nil
}

func carriesListedKey(status mdl.KeyEntryStatus) bool {
	return status == mdl.KEYENTRYSTATUS_AVAILABLE || status == mdl.KEYENTRYSTATUS_REFUSED
}

func matchesKey(status mdl.KeyEntryStatus) bool {
	return status != mdl.KEYENTRYSTATUS_NOT_FOUND && status != mdl.KEYENTRYSTATUS_INVALID_HANDLE
}

// validateListedKey holds an entry to one variant of the requested type and
// returns its handle.
func validateListedKey(requested mdl.KeyRequestType, key *mdl.ListedKeyV2) ([]mdl.MetadataAttribute, error) {
	pair, secret := key.ListedKeyPairV2Dto, key.ListedSecretKeyV2Dto
	switch {
	case (pair == nil) == (secret == nil):
		return nil, errResponseShape("a listed key must populate exactly one variant")
	case requested == mdl.KEYREQUESTTYPE_KEY_PAIR && pair != nil:
		return pair.KeyPairMeta, validateListedKeyPair(pair)
	case requested == mdl.KEYREQUESTTYPE_SECRET && secret != nil:
		return secret.KeyMeta, validateListedSecretKey(secret)
	default:
		return nil, errResponseShape("key listing must return only keys of the requested key request type")
	}
}

// validateEntryKeyData holds the descriptor of a key an entry cannot carry
// whole to the requested type. A key pair listing describes such a pair by
// its private key.
func validateEntryKeyData(requested mdl.KeyRequestType, data *mdl.KeyDataV2) error {
	if data == nil {
		return nil
	}
	if keyDataArms(data) != 1 {
		return errResponseShape("keyData must describe the key once")
	}
	switch {
	case requested == mdl.KEYREQUESTTYPE_KEY_PAIR && data.PrivateKeyDataV2Dto != nil:
		private := data.PrivateKeyDataV2Dto
		return firstError(
			validatePrivateDescriptor(private, "keyData"),
			validateMetadataElements(private.Metadata, keyDataMetadataField),
		)
	case requested == mdl.KEYREQUESTTYPE_SECRET && data.SecretKeyDataV2Dto != nil:
		secret := data.SecretKeyDataV2Dto
		return firstError(
			validateSecretDescriptor(secret, "keyData"),
			validateMetadataElements(secret.Metadata, keyDataMetadataField),
		)
	default:
		return errResponseShape("keyData must describe a key of the requested key request type")
	}
}

func validateListedKeyPair(pair *mdl.ListedKeyPairV2Dto) error {
	if err := validateKeyRequestType(pair.KeyRequestType, mdl.KEYREQUESTTYPE_KEY_PAIR); err != nil {
		return err
	}
	if len(pair.KeyPairMeta) == 0 {
		return errResponseShape("keyPairMeta must not be empty")
	}
	if len(pair.PrivateKeyData.KeyMeta) == 0 {
		return errResponseShape("privateKeyData.keyMeta must not be empty")
	}
	priv := &pair.PrivateKeyData.KeyData
	if err := validatePrivateDescriptor(priv, privateKeyDataField); err != nil {
		return err
	}
	if pair.PublicKeyData != nil {
		if len(pair.PublicKeyData.KeyMeta) == 0 {
			return errResponseShape("publicKeyData.keyMeta must not be empty")
		}
		if err := validatePublicHalf(&pair.PublicKeyData.KeyData, priv.Algorithm); err != nil {
			return err
		}
	}
	return firstError(
		validateMetadataElements(pair.KeyPairMeta, "keyPairMeta"),
		validateKeyHalvesMetadata(pair.PublicKeyData, &pair.PrivateKeyData),
	)
}

func validateListedSecretKey(key *mdl.ListedSecretKeyV2Dto) error {
	if len(key.KeyMeta) == 0 {
		return errResponseShape("keyMeta must not be empty")
	}
	data := &key.KeyData
	return firstError(
		validateKeyRequestType(key.KeyRequestType, mdl.KEYREQUESTTYPE_SECRET),
		validateSecretDescriptor(data, "keyData"),
		validateMetadataElements(key.KeyMeta, "keyMeta"),
		validateMetadataElements(data.Metadata, keyDataMetadataField),
	)
}

// validateAlgorithmFamily mirrors Core's KeyDataV2Dto.isAlgorithmMatchingType.
// An Unknown algorithm fits either key type.
func validateAlgorithmFamily(keyType string, algorithm mdl.KeyAlgorithm, field string) error {
	if algorithm == mdl.KEYALGORITHM_UNKNOWN || secretKeyAlgorithms[algorithm] == (keyType == keyTypeSecret) {
		return nil
	}
	return errResponseShape(field + " must carry an algorithm of key type " + keyType)
}

// secretKeyAlgorithms lists the symmetric key algorithms. Every other known
// algorithm belongs to a key pair, as Core's KeyAlgorithm.isKeyPairAlgorithm
// marks it.
var secretKeyAlgorithms = map[mdl.KeyAlgorithm]bool{
	mdl.KEYALGORITHM_AES: true,
}

// unambiguousHandle reports whether a handle can name one key: a repeated
// name, a content item without data or an encoding failure makes it ambiguous.
func unambiguousHandle(handle []mdl.MetadataAttribute) bool {
	names := make(map[string]bool, len(handle))
	for _, attribute := range handle {
		raw, err := json.Marshal(attribute)
		if err != nil {
			return false
		}
		var decoded struct {
			Name    string `json:"name"`
			Content []struct {
				Data *json.RawMessage `json:"data"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return false
		}
		if names[decoded.Name] {
			return false
		}
		names[decoded.Name] = true
		for _, item := range decoded.Content {
			if item.Data == nil {
				return false
			}
		}
	}
	return true
}
