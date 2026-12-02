package shared

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type stubRegistrable struct{ info InterfaceInfo }

func (s stubRegistrable) Mount(Router)             {}
func (s stubRegistrable) Interface() InterfaceInfo { return s.info }

func TestInfoListsSignatureFormatting(t *testing.T) {
	if InterfaceCodeSignatureFormatting != "signatureFormatting" {
		t.Fatalf("code = %q", InterfaceCodeSignatureFormatting)
	}
	reg := stubRegistrable{InterfaceInfo{Code: InterfaceCodeSignatureFormatting, Version: VersionV2}}
	c, err := New(Register(reg))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	c.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v2/info", nil))

	var got V2InfoResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, i := range got.Interfaces {
		if i.Code == "signatureFormatting" && i.Version == "v2" {
			return
		}
	}
	t.Fatalf("interface not listed: %s", w.Body)
}
