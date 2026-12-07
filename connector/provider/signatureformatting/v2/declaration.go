package signatureformatting

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/signatureformatting/v2"
)

var familyCode = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

const reservedGroupPrefix = "__"

// levelOrder is the order a family climbs: it declares a prefix of it.
var levelOrder = []mdl.SignatureLevel{
	mdl.SIGNATURELEVEL_SIGNED,
	mdl.SIGNATURELEVEL_TIMESTAMPED,
	mdl.SIGNATURELEVEL_LONG_TERM,
	mdl.SIGNATURELEVEL_ARCHIVAL,
}

// operations lists every operation that can carry attribute definitions.
var operations = []Operation{
	mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_DTBS,
	mdl.SIGNATUREFORMATTINGOPERATION_EMBED_SIGNATURE_VALUE,
	mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_SIGNATURE_TIMESTAMP_IMPRINT,
	mdl.SIGNATUREFORMATTINGOPERATION_EMBED_SIGNATURE_TIMESTAMP,
	mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_ARCHIVE_TIMESTAMP_IMPRINT,
	mdl.SIGNATUREFORMATTINGOPERATION_EMBED_ARCHIVE_TIMESTAMP,
	mdl.SIGNATUREFORMATTINGOPERATION_EXTEND_TO_LEVEL,
}

// declaration is what a provider declares, read once and checked.
type declaration struct {
	family Family
	attrs  map[Operation]Attributes
}

func newDeclaration(p Provider) (*declaration, error) {
	d := &declaration{family: p.Family(), attrs: make(map[Operation]Attributes, len(operations))}
	if err := checkFamily(d.family); err != nil {
		return nil, err
	}
	seen := map[string]definition{}
	for _, op := range operations {
		a := p.Attributes(op)
		if err := checkAttributes(op, a, seen); err != nil {
			return nil, fmt.Errorf("attributes of %s: %w", op, err)
		}
		d.attrs[op] = a
	}
	return d, nil
}

func (d *declaration) declares(level mdl.SignatureLevel) bool {
	return slices.ContainsFunc(d.family.Levels, func(l mdl.SignatureLevelDeclaration) bool { return l.Level == level })
}

func checkFamily(f Family) error {
	if !familyCode.MatchString(f.Code) {
		return fmt.Errorf("family code %q must match %s", f.Code, familyCode)
	}
	if strings.TrimSpace(f.Label) == "" {
		return errors.New("family label must not be blank")
	}
	if len(f.Levels) == 0 {
		return errors.New("family declares no levels")
	}
	for i, l := range f.Levels {
		if i >= len(levelOrder) || l.Level != levelOrder[i] {
			return fmt.Errorf("level %d is %q: levels follow %v in order, each once, without gaps", i+1, l.Level, levelOrder)
		}
		if l.Name != nil && strings.TrimSpace(*l.Name) == "" {
			return fmt.Errorf("level %q has a blank name: give it a name or leave the name out", l.Level)
		}
	}
	if len(f.TransferModes) == 0 {
		return errors.New("family declares no transfer modes")
	}
	return nil
}

// definition is the part of an attribute definition the checks read.
type definition struct {
	UUID        string                   `json:"uuid"`
	Name        string                   `json:"name"`
	Type        mdl.AttributeType        `json:"type"`
	ContentType mdl.AttributeContentType `json:"contentType"`
	Properties  struct {
		Group string `json:"group"`
	} `json:"properties"`
	raw            []byte
	signingRequest bool
}

func define(a mdl.BaseAttributeDto) (definition, error) {
	var d definition
	raw, err := json.Marshal(a)
	if err == nil {
		err = json.Unmarshal(raw, &d)
	}
	d.raw = raw
	return d, err
}

// defineAll describes a list of definitions and refuses a name listed twice
// or a group the platform reserves.
func defineAll(list []mdl.BaseAttributeDto) ([]definition, error) {
	defs := make([]definition, 0, len(list))
	names := map[string]bool{}
	for _, a := range list {
		d, err := define(a)
		if err != nil {
			return nil, fmt.Errorf("attribute definition cannot be read: %w", err)
		}
		if names[d.Name] {
			return nil, fmt.Errorf("attribute %q is listed twice", d.Name)
		}
		if strings.HasPrefix(d.Properties.Group, reservedGroupPrefix) {
			return nil, fmt.Errorf("attribute %q is in group %q: the platform reserves groups starting with %q",
				d.Name, d.Properties.Group, reservedGroupPrefix)
		}
		names[d.Name] = true
		defs = append(defs, d)
	}
	return defs, nil
}

// checkAttributes checks one operation's definitions; seen carries the
// definition each name had in the operations checked before. Only computeDtbs
// may list signing request attributes, a signing request attribute's name may
// not be a signing profile attribute of any operation, and a UUID names one
// attribute.
func checkAttributes(op Operation, a Attributes, seen map[string]definition) error {
	if len(a.SigningRequest) > 0 && op != mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_DTBS {
		return errors.New("only computeDtbs may list signing request attributes")
	}
	signingProfile, err := defineAll(a.SigningProfile)
	if err != nil {
		return err
	}
	signingRequest, err := defineAll(a.SigningRequest)
	if err != nil {
		return err
	}
	if err := checkSigningRequestAttributes(signingProfile, signingRequest); err != nil {
		return err
	}
	for _, d := range append(signingProfile, signingRequest...) {
		prev, ok := seen[d.Name]
		switch {
		case ok && prev.signingRequest != d.signingRequest:
			return fmt.Errorf("attribute %q is a signing profile attribute of one operation and a signing request attribute of another", d.Name)
		case ok && !bytes.Equal(prev.raw, d.raw):
			return fmt.Errorf("attribute %q has two different definitions", d.Name)
		}
		if other, ok := nameWithUUID(seen, d.UUID); ok && other != d.Name {
			return fmt.Errorf("attributes %q and %q share UUID %s", other, d.Name, d.UUID)
		}
		seen[d.Name] = d
	}
	return nil
}

// checkSigningRequestAttributes marks the signing request definitions and checks
// them against one operation's signing profile definitions. A signing request
// attribute's group needs a name apart from every signing request attribute,
// because a signing profile allows either by name.
func checkSigningRequestAttributes(signingProfile, signingRequest []definition) error {
	signingRequestNames := make(map[string]bool, len(signingRequest))
	for i := range signingRequest {
		signingRequest[i].signingRequest = true
		signingRequestNames[signingRequest[i].Name] = true
	}
	for _, d := range signingRequest {
		if slices.ContainsFunc(signingProfile, func(p definition) bool { return p.Name == d.Name }) {
			return fmt.Errorf("attribute %q is both a signing profile and a signing request attribute", d.Name)
		}
		if d.Type != mdl.ATTRIBUTETYPE_DATA {
			return fmt.Errorf("signing request attribute %q must be a data attribute", d.Name)
		}
		if group := d.Properties.Group; signingRequestNames[group] {
			return fmt.Errorf("signing request attribute %q is in group %q, which also names a signing request attribute", d.Name, group)
		}
	}
	return nil
}

func nameWithUUID(seen map[string]definition, uuid string) (string, bool) {
	for name, d := range seen {
		if d.UUID == uuid {
			return name, true
		}
	}
	return "", false
}

// capability returns the provider's implementation of T when the family
// declares the level that needs it, and an error when it does not implement T.
func capability[T any](p Provider, d *declaration, level mdl.SignatureLevel, name string) (T, error) {
	var none T
	if !d.declares(level) {
		return none, nil
	}
	c, ok := p.(T)
	if !ok {
		return none, fmt.Errorf("family declares level %q but the provider does not implement %s", level, name)
	}
	return c, nil
}

// operationLevel is the level that makes an operation reachable.
var operationLevel = map[Operation]mdl.SignatureLevel{
	mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_DTBS:                        mdl.SIGNATURELEVEL_SIGNED,
	mdl.SIGNATUREFORMATTINGOPERATION_EMBED_SIGNATURE_VALUE:               mdl.SIGNATURELEVEL_SIGNED,
	mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_SIGNATURE_TIMESTAMP_IMPRINT: mdl.SIGNATURELEVEL_TIMESTAMPED,
	mdl.SIGNATUREFORMATTINGOPERATION_EMBED_SIGNATURE_TIMESTAMP:           mdl.SIGNATURELEVEL_TIMESTAMPED,
	mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_ARCHIVE_TIMESTAMP_IMPRINT:   mdl.SIGNATURELEVEL_ARCHIVAL,
	mdl.SIGNATUREFORMATTINGOPERATION_EMBED_ARCHIVE_TIMESTAMP:             mdl.SIGNATURELEVEL_ARCHIVAL,
	mdl.SIGNATUREFORMATTINGOPERATION_EXTEND_TO_LEVEL:                     mdl.SIGNATURELEVEL_LONG_TERM,
}

// attributesOf returns the definitions of an operation the family reaches,
// and none for an operation it never reaches.
func (d *declaration) attributesOf(op Operation) Attributes {
	if !d.declares(operationLevel[op]) {
		return Attributes{}
	}
	return d.attrs[op]
}
