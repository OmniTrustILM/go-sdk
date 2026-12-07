package signatureformatting

import (
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/signatureformatting/v2"
)

func str(name, label string) mdl.BaseAttributeDto {
	return dataAttr(name, label, mdl.ATTRIBUTECONTENTTYPE_STRING)
}

func strInGroup(name, group string) mdl.BaseAttributeDto {
	a := str(name, name)
	a.BaseAttributeDtoV3.DataAttributeV3.Properties.Group = &group
	return a
}

func withUUID(a mdl.BaseAttributeDto, uuid string) mdl.BaseAttributeDto {
	a.BaseAttributeDtoV3.DataAttributeV3.Uuid = uuid
	return a
}

func TestNewHandler(t *testing.T) {
	computeDtbs := mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_DTBS
	embed := mdl.SIGNATUREFORMATTINGOPERATION_EMBED_SIGNATURE_VALUE

	tests := []struct {
		name  string
		build func() Provider
		want  string // empty: no error
	}{
		{"valid", func() Provider { return newBasic(levelSigned) }, ""},
		{"nil provider", func() Provider { return nil }, "provider must not be nil"},
		{"uppercase code", func() Provider { return withFamily(func(f *Family) { f.Code = "Mrtd" }) }, `family code "Mrtd"`},
		{"leading digit code", func() Provider { return withFamily(func(f *Family) { f.Code = "1x" }) }, `family code "1x"`},
		{"empty code", func() Provider { return withFamily(func(f *Family) { f.Code = "" }) }, "family code"},
		{"blank label", func() Provider { return withFamily(func(f *Family) { f.Label = " " }) }, "family label"},
		{"no levels", func() Provider { return newBasic() }, "no levels"},
		{"first level timestamped", func() Provider { return newBasic(levelTimestamped) }, `level 1 is "timestamped"`},
		{"gap in levels", func() Provider { return newBasic(levelSigned, levelLongTerm) }, `level 2 is "long_term"`},
		{"repeated level", func() Provider { return newBasic(levelSigned, levelSigned) }, `level 2 is "signed"`},
		{"too many levels", func() Provider {
			return newBasic(levelSigned, levelTimestamped, levelLongTerm, levelArchival, levelArchival)
		}, `level 5 is "archival"`},
		{"unnamed level", func() Provider { return withFamily(func(f *Family) { f.Levels[0].Name = nil }) }, ""},
		{"blank level name", func() Provider {
			return withFamily(func(f *Family) { f.Levels[0].Name = mdl.PtrString(" ") })
		}, `level "signed" has a blank name`},
		{"no transfer modes", func() Provider { return withFamily(func(f *Family) { f.TransferModes = nil }) }, "no transfer modes"},
		{"name in both lists", func() Provider {
			return withAttrs(computeDtbs, Attributes{SigningProfile: list(str("a", "A")), SigningRequest: list(str("a", "A"))})
		}, `"a" is both a signing profile and a signing request attribute`},
		{"signing request attribute that is not data", func() Provider {
			return withAttrs(computeDtbs, Attributes{SigningRequest: list(infoAttr("note"))})
		}, `signing request attribute "note" must be a data attribute`},
		{"name listed twice", func() Provider {
			return withAttrs(computeDtbs, Attributes{SigningProfile: list(str("a", "A"), str("a", "A"))})
		}, `"a" is listed twice`},
		{"two definitions across operations", func() Provider {
			p := newBasic(levelSigned)
			p.attrs = map[Operation]Attributes{
				computeDtbs: {SigningProfile: list(str("a", "First"))},
				embed:       {SigningProfile: list(str("a", "Second"))},
			}
			return p
		}, `"a" has two different definitions`},
		{"one UUID under two names", func() Provider {
			p := newBasic(levelSigned)
			p.attrs = map[Operation]Attributes{
				computeDtbs: {SigningProfile: list(str("a", "A"))},
				embed:       {SigningProfile: list(withUUID(str("b", "B"), uuidOf("a")))},
			}
			return p
		}, `share UUID ` + uuidOf("a")},
		{"same definition across operations", func() Provider {
			p := newBasic(levelSigned)
			p.attrs = map[Operation]Attributes{
				computeDtbs: {SigningProfile: list(str("a", "A"))},
				embed:       {SigningProfile: list(str("a", "A"))},
			}
			return p
		}, ""},
		{"signing request attributes outside computeDtbs", func() Provider {
			return withAttrs(embed, Attributes{SigningRequest: list(str("t", "T"))})
		}, "only computeDtbs may list signing request attributes"},
		{"signing request attribute that is a signing profile attribute elsewhere", func() Provider {
			p := newBasic(levelSigned)
			p.attrs = map[Operation]Attributes{
				computeDtbs: {SigningRequest: list(str("a", "A"))},
				embed:       {SigningProfile: list(str("a", "A"))},
			}
			return p
		}, `"a" is a signing profile attribute of one operation and a signing request attribute of another`},
		{"signing profile attribute in a reserved group", func() Provider {
			return withAttrs(embed, Attributes{SigningProfile: list(strInGroup("a", "__platform"))})
		}, `attribute "a" is in group "__platform"`},
		{"signing request attribute in a reserved group", func() Provider {
			return withAttrs(computeDtbs, Attributes{SigningRequest: list(strInGroup("t", "__"))})
		}, `attribute "t" is in group "__"`},
		{"signing request attribute grouped under another signing request attribute's name", func() Provider {
			return withAttrs(computeDtbs, Attributes{SigningRequest: list(str("seal", "Seal"), strInGroup("reason", "seal"))})
		}, `signing request attribute "reason" is in group "seal", which also names a signing request attribute`},
		{"signing request attribute grouped under its own name", func() Provider {
			return withAttrs(computeDtbs, Attributes{SigningRequest: list(strInGroup("seal", "seal"))})
		}, `signing request attribute "seal" is in group "seal", which also names a signing request attribute`},
		{"signing request attribute grouped under a signing profile attribute's name", func() Provider {
			return withAttrs(computeDtbs, Attributes{SigningProfile: list(str("seal", "Seal")), SigningRequest: list(strInGroup("reason", "seal"))})
		}, ""},
		{"attribute in a group starting with one underscore", func() Provider {
			return withAttrs(computeDtbs, Attributes{SigningRequest: list(strInGroup("t", "_seal"))})
		}, ""},
		{"timestamped without SignatureTimestamper", func() Provider { return newBasic(levelSigned, levelTimestamped) }, "SignatureTimestamper"},
		{"long_term without Extender", func() Provider {
			return withTimestamp{basic: newBasic(levelSigned, levelTimestamped, levelLongTerm)}
		}, "Extender"},
		{"archival without ArchiveTimestamper", func() Provider {
			return &fullExceptArchive{full: newFull(new(bool)), levels: []mdl.SignatureLevel{levelSigned, levelTimestamped, levelLongTerm, levelArchival}}
		}, "ArchiveTimestamper"},
		{"every capability", func() Provider { return newFull(new(bool)) }, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewHandler(tc.build())
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("error = %v, want one naming %q", err, tc.want)
			}
		})
	}
}

func TestNewHandlerReadsDeclarationOnce(t *testing.T) {
	p := &countingProvider{basic: newBasic(levelSigned)}
	if _, err := NewHandler(p); err != nil {
		t.Fatal(err)
	}
	if p.families != 1 || p.attributes != len(operations) {
		t.Fatalf("Family read %d times, Attributes %d times", p.families, p.attributes)
	}
}

func TestNewHandlerSurfacesUnreadableDefinition(t *testing.T) {
	p := newBasic(levelSigned)
	p.attrs = map[Operation]Attributes{mdl.SIGNATUREFORMATTINGOPERATION_COMPUTE_DTBS: {SigningProfile: []mdl.BaseAttributeDto{{}}}}
	if _, err := NewHandler(p); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("error = %v", err)
	}
}

func list(a ...mdl.BaseAttributeDto) []mdl.BaseAttributeDto { return a }

func withFamily(edit func(*Family)) *basic {
	p := newBasic(levelSigned)
	edit(&p.family)
	return p
}

func withAttrs(op Operation, a Attributes) *basic {
	p := newBasic(levelSigned)
	p.attrs = map[Operation]Attributes{op: a}
	return p
}

// fullExceptArchive declares every level but hides the archive capability.
type fullExceptArchive struct {
	*full
	levels []mdl.SignatureLevel
}

func (f *fullExceptArchive) Family() Family { return demoFamily(f.levels...) }

// ComputeArchiveTimestampImprint shadows the promoted method with a different
// signature, so the type no longer implements ArchiveTimestamper.
func (f *fullExceptArchive) ComputeArchiveTimestampImprint() {}

type countingProvider struct {
	*basic
	families, attributes int
}

func (c *countingProvider) Family() Family {
	c.families++
	return c.basic.Family()
}

func (c *countingProvider) Attributes(op Operation) Attributes {
	c.attributes++
	return c.basic.Attributes(op)
}
