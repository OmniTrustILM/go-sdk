package signatureformatting

import (
	"reflect"
	"testing"

	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

func TestAttributesRejectedCarriesEveryCause(t *testing.T) {
	missingFont := shared.Cause{Name: "visibleSignature", Reason: "no font is set", FillableBy: "visible_signature_font"}
	blankText := shared.Cause{Name: "signatureText", Reason: "signatureText is blank"}

	err := AttributesRejected("2 attributes at 100% refused", missingFont, blankText)

	causes, _ := err.Properties["causes"].([]shared.Cause)
	if err.Status != 422 || err.ErrorCode != "ATTRIBUTES_REJECTED" || err.Detail != "2 attributes at 100% refused" {
		t.Fatalf("error = %+v, want 422 ATTRIBUTES_REJECTED with the detail as given", err)
	}
	if !reflect.DeepEqual(causes, []shared.Cause{missingFont, blankText}) {
		t.Fatalf("causes = %+v, want both causes in order", causes)
	}
}
