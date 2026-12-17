package signatureformatting

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/signatureformatting/v2"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

func attrOf(t *testing.T, name, version, contentType, content string) mdl.RequestAttribute {
	t.Helper()
	raw := `{"uuid":"d0235059-d463-4937-a2aa-20efdd000001","name":"` + name + `","version":"` + version +
		`","contentType":"` + contentType + `","content":[` + content + `]}`
	var a mdl.RequestAttribute
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func stringAttr(t *testing.T, name, value string) mdl.RequestAttribute {
	return attrOf(t, name, "v3", "string", `{"contentType":"string","data":"`+value+`"}`)
}

func boolAttr(t *testing.T, name string, value bool) mdl.RequestAttribute {
	data := "false"
	if value {
		data = "true"
	}
	return attrOf(t, name, "v3", "boolean", `{"contentType":"boolean","data":`+data+`}`)
}

func declaredAttrs() Attributes {
	return Attributes{
		SigningProfile: list(str("prefix", "Prefix"), dataAttr("strict", "Strict", mdl.ATTRIBUTECONTENTTYPE_BOOLEAN)),
		SigningRequest: list(str("tag", "Tag")),
	}
}

func requireRefusedCauses(t *testing.T, err error) []shared.Cause {
	t.Helper()
	var se *shared.Error
	if !errors.As(err, &se) || se.Status != 422 || se.ErrorCode != "ATTRIBUTES_REJECTED" {
		t.Fatalf("error = %v, want 422 ATTRIBUTES_REJECTED", err)
	}
	causes, _ := se.Properties["causes"].([]shared.Cause)
	return causes
}

func wantRejected(t *testing.T, err error, name, reason string) {
	t.Helper()
	causes := requireRefusedCauses(t, err)
	if len(causes) != 1 || causes[0].Name != name || !strings.Contains(causes[0].Reason, reason) {
		t.Fatalf("causes = %+v, want one cause naming %q with a reason containing %q", causes, name, reason)
	}
}

func TestResolveReturnsProfileValue(t *testing.T) {
	v, err := Resolve(declaredAttrs(), []mdl.RequestAttribute{stringAttr(t, "prefix", "P"), boolAttr(t, "strict", true)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := v.String("prefix"); !ok || s != "P" {
		t.Fatalf("prefix = %q, %v", s, ok)
	}
	if b, ok := v.Bool("strict"); !ok || !b {
		t.Fatalf("strict = %v, %v", b, ok)
	}
	if !v.Has("prefix") || v.Has("tag") {
		t.Fatal("Has reports the wrong names")
	}
}

func TestResolveRequestWins(t *testing.T) {
	v, err := Resolve(declaredAttrs(),
		[]mdl.RequestAttribute{stringAttr(t, "tag", "from-profile")},
		[]mdl.RequestAttribute{stringAttr(t, "tag", "from-request")})
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := v.String("tag"); s != "from-request" {
		t.Fatalf("tag = %q", s)
	}
}

func TestResolveIgnoresUndeclaredSigningProfileAttributes(t *testing.T) {
	v, err := Resolve(declaredAttrs(), []mdl.RequestAttribute{stringAttr(t, "other", "x"), attrOf(t, "legacy", "v2", "string", "")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 0 {
		t.Fatalf("values = %v", v)
	}
}

func TestResolveRefusals(t *testing.T) {
	tests := []struct {
		name           string
		profile, reqst []mdl.RequestAttribute
		refused        string
		reason         string
	}{
		{"undeclared signing request attribute", nil, []mdl.RequestAttribute{stringAttr(t, "prefix", "x")}, "prefix", "not a signing request attribute"},
		{"unknown signing request attribute", nil, []mdl.RequestAttribute{stringAttr(t, "nope", "x")}, "nope", "not a signing request attribute"},
		{"wrong content type in request", nil, []mdl.RequestAttribute{boolAttr(t, "tag", true)}, "tag", "content type"},
		{"wrong content type in profile", []mdl.RequestAttribute{boolAttr(t, "prefix", true)}, nil, "prefix", "content type"},
		{"wrong content item type", []mdl.RequestAttribute{attrOf(t, "strict", "v3", "boolean", `{"contentType":"string","data":"true"}`)}, nil, "strict", "a content item"},
		{"schema v2 in request", nil, []mdl.RequestAttribute{attrOf(t, "tag", "v2", "string", "")}, "tag", "schema version v3"},
		{"schema v2 in profile", []mdl.RequestAttribute{attrOf(t, "prefix", "v2", "string", "")}, nil, "prefix", "schema version v3"},
		{"name twice in request", nil, []mdl.RequestAttribute{stringAttr(t, "tag", "a"), stringAttr(t, "tag", "b")}, "tag", "more than once"},
		{"name twice in profile", []mdl.RequestAttribute{stringAttr(t, "prefix", "a"), stringAttr(t, "prefix", "b")}, nil, "prefix", "more than once"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Resolve(declaredAttrs(), tc.profile, tc.reqst)
			wantRejected(t, err, tc.refused, tc.reason)
		})
	}
}

func TestResolveRefusesEveryFaultyAttribute(t *testing.T) {
	profile := []mdl.RequestAttribute{boolAttr(t, "prefix", true)}
	request := []mdl.RequestAttribute{stringAttr(t, "nope", "x"), attrOf(t, "tag", "v2", "string", "")}

	_, err := Resolve(declaredAttrs(), profile, request)

	var names []string
	for _, c := range requireRefusedCauses(t, err) {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "prefix,nope,tag" {
		t.Fatalf("refused names = %v, want prefix, nope and tag", names)
	}
	var se *shared.Error
	errors.As(err, &se)
	wantDetail := `prefix has content type "boolean", but its definition has "string"; ` +
		"nope is not a signing request attribute of this operation; tag must use schema version v3."
	if se.Detail != wantDetail {
		t.Fatalf("detail = %q, want %q", se.Detail, wantDetail)
	}
}

func TestResolveReturnsNoValuesWhenItRefuses(t *testing.T) {
	profile := []mdl.RequestAttribute{stringAttr(t, "prefix", "P")}
	request := []mdl.RequestAttribute{stringAttr(t, "tag", "a"), stringAttr(t, "tag", "b")}

	values, err := Resolve(declaredAttrs(), profile, request)

	wantRejected(t, err, "tag", "more than once")
	if values != nil {
		t.Fatalf("values = %v, want none with a refusal", values)
	}
}

func TestResolveNamesAnAttributeFaultyInBothListsOnce(t *testing.T) {
	profile := []mdl.RequestAttribute{boolAttr(t, "tag", true)}
	request := []mdl.RequestAttribute{boolAttr(t, "tag", false)}

	_, err := Resolve(declaredAttrs(), profile, request)

	wantRejected(t, err, "tag", "content type")
}

func TestResolveGivesANamelessAttributeANamelessCause(t *testing.T) {
	_, err := Resolve(declaredAttrs(), nil, []mdl.RequestAttribute{{}})

	wantRejected(t, err, "", "an attribute without a name is not a signing request attribute")
}

func TestResolveNamesARepeatedAttributeOnce(t *testing.T) {
	request := []mdl.RequestAttribute{stringAttr(t, "tag", "a"), stringAttr(t, "tag", "b"), stringAttr(t, "tag", "c")}

	_, err := Resolve(declaredAttrs(), nil, request)

	wantRejected(t, err, "tag", "more than once")
}

func TestResolveRefusalsDoNotEchoValues(t *testing.T) {
	mistyped := attrOf(t, "strict", "v3", "string", `{"contentType":"string","data":"secret-value"}`)

	_, err := Resolve(declaredAttrs(), []mdl.RequestAttribute{mistyped}, nil)

	causes := requireRefusedCauses(t, err)
	if strings.Contains(err.Error(), "secret-value") || strings.Contains(causes[0].Reason, "secret-value") {
		t.Fatalf("refusal echoes the value: %v, causes %+v", err, causes)
	}
}

func TestValuesAccessorsReportAbsentOnMismatch(t *testing.T) {
	v, err := Resolve(declaredAttrs(), []mdl.RequestAttribute{stringAttr(t, "prefix", "P"), boolAttr(t, "strict", true)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.String("strict"); ok {
		t.Error("String on a boolean attribute must report absent")
	}
	if _, ok := v.Bool("prefix"); ok {
		t.Error("Bool on a string attribute must report absent")
	}
	if _, ok := v.String("undeclared"); ok {
		t.Error("String on an undeclared name must report absent")
	}
	if _, ok := v.Bool("undeclared"); ok {
		t.Error("Bool on an undeclared name must report absent")
	}
}

func TestValuesReadTextAttributes(t *testing.T) {
	declared := Attributes{SigningProfile: list(dataAttr("note", "Note", mdl.ATTRIBUTECONTENTTYPE_TEXT))}
	a := attrOf(t, "note", "v3", "text", `{"contentType":"text","data":"hello"}`)
	v, err := Resolve(declared, []mdl.RequestAttribute{a}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := v.String("note"); !ok || s != "hello" {
		t.Fatalf("note = %q, %v", s, ok)
	}
}

func TestResolveRejectsUnreadableDeclaration(t *testing.T) {
	if _, err := Resolve(Attributes{SigningProfile: []mdl.BaseAttributeDto{{}}}, nil, nil); err == nil {
		t.Fatal("an unreadable signing profile definition must fail")
	}
	if _, err := Resolve(Attributes{SigningRequest: []mdl.BaseAttributeDto{{}}}, nil, nil); err == nil {
		t.Fatal("an unreadable signing request definition must fail")
	}
}
