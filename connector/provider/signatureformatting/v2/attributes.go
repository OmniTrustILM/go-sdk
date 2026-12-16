package signatureformatting

import (
	"fmt"
	"strings"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/signatureformatting/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

// Values are the attribute values of one operation after the profile's and the
// request's have been merged, keyed by attribute name.
type Values map[string][]mdl.BaseAttributeContentDtoV3

// Resolve merges the signing profile attribute values with the request's for
// one operation, the request winning, and ignores the profile's values of other
// operations. It refuses a signing request attribute the operation does not
// declare, a name sent twice in one list, an attribute that is not schema v3
// and a value or content item whose content type differs from its definition,
// all in one ATTRIBUTES_REJECTED refusal with one cause per attribute, and then
// returns no values.
func Resolve(declared Attributes, profile, request []mdl.RequestAttribute) (Values, error) {
	known, err := index(declared.SigningProfile, declared.SigningRequest)
	if err != nil {
		return nil, err
	}
	requestable, err := index(declared.SigningRequest)
	if err != nil {
		return nil, err
	}
	values := Values{}
	var refused refusals
	values.merge(profile, known, false, &refused)
	values.merge(request, requestable, true, &refused)
	if err := refused.rejection(); err != nil {
		return nil, err
	}
	return values, nil
}

// refusals collects one cause per refused attribute, keeping each name's first
// reason.
type refusals struct {
	causes []shared.Cause
	names  map[string]bool
}

func (r *refusals) refuseOnce(name, reason string) {
	if r.names[name] {
		return
	}
	if r.names == nil {
		r.names = map[string]bool{}
	}
	r.names[name] = true
	r.causes = append(r.causes, shared.Cause{Name: name, Reason: reason})
}

func (r *refusals) rejection() error {
	if len(r.causes) == 0 {
		return nil
	}
	reasons := make([]string, len(r.causes))
	for i, c := range r.causes {
		reasons[i] = c.Reason
	}
	return AttributesRejected(strings.Join(reasons, "; ")+".", r.causes[0], r.causes[1:]...)
}

// index maps the names of the definitions in lists to their definitions.
func index(lists ...[]mdl.BaseAttributeDto) (map[string]definition, error) {
	byName := map[string]definition{}
	for _, list := range lists {
		defs, err := defineAll(list)
		if err != nil {
			return nil, err
		}
		for _, d := range defs {
			byName[d.Name] = d
		}
	}
	return byName, nil
}

// merge checks list against the definitions in allowed, stores the values it
// accepts and refuses the others. An attribute outside allowed is refused when
// strict, otherwise ignored.
func (v Values) merge(list []mdl.RequestAttribute, allowed map[string]definition, strict bool, refused *refusals) {
	seen := map[string]bool{}
	for _, a := range list {
		name := attributeName(a)
		def, declared := allowed[name]
		switch {
		case !declared && strict:
			refused.refuseOnce(name, subject(name)+" is not a signing request attribute of this operation")
		case !declared:
			continue
		case seen[name]:
			refused.refuseOnce(name, subject(name)+" is sent more than once")
		default:
			seen[name] = true
			if fault := checkValue(a.RequestAttributeV3, def); fault != "" {
				refused.refuseOnce(name, subject(name)+" "+fault)
				continue
			}
			v[name] = a.RequestAttributeV3.Content
		}
	}
}

// subject is how a reason names the attribute, including one sent without a
// name.
func subject(name string) string {
	if name == "" {
		return "an attribute without a name"
	}
	return name
}

// checkValue returns what is wrong with a value, or "" when it uses schema v3
// and it and every content item carry its definition's content type.
func checkValue(a *mdl.RequestAttributeV3, def definition) string {
	if a == nil {
		return "must use schema version v3"
	}
	if a.ContentType != def.ContentType {
		return fmt.Sprintf("has content type %q, but its definition has %q", a.ContentType, def.ContentType)
	}
	for _, c := range a.Content {
		if got := contentTypeOf(c); got != def.ContentType {
			return fmt.Sprintf("has a content item of type %q, but its definition has %q", got, def.ContentType)
		}
	}
	return ""
}

// contentTypeOf returns the content type a content item carries, or "" when it
// carries none.
func contentTypeOf(c mdl.BaseAttributeContentDtoV3) mdl.AttributeContentType {
	if typed, ok := c.GetActualInstance().(interface {
		GetContentType() mdl.AttributeContentType
	}); ok {
		return typed.GetContentType()
	}
	return ""
}

func attributeName(a mdl.RequestAttribute) string {
	switch {
	case a.RequestAttributeV3 != nil:
		return a.RequestAttributeV3.Name
	case a.RequestAttributeV2 != nil:
		return a.RequestAttributeV2.Name
	default:
		return ""
	}
}

// Has reports whether the attribute has a value.
func (v Values) Has(name string) bool {
	_, ok := v[name]
	return ok
}

// String returns the value of a string or text attribute.
func (v Values) String(name string) (string, bool) {
	if c := v[name]; len(c) > 0 {
		switch {
		case c[0].StringAttributeContentV3 != nil:
			return c[0].StringAttributeContentV3.Data, true
		case c[0].TextAttributeContentV3 != nil:
			return c[0].TextAttributeContentV3.Data, true
		}
	}
	return "", false
}

// Bool returns the value of a boolean attribute.
func (v Values) Bool(name string) (bool, bool) {
	if c := v[name]; len(c) > 0 && c[0].BooleanAttributeContentV3 != nil {
		return c[0].BooleanAttributeContentV3.Data, true
	}
	return false, false
}
