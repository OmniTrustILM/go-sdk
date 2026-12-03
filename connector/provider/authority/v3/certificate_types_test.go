package authority_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

const certificateTypesPath = "/v3/authorityProvider/authorities/certificateTypes"

type certificateTypesStub struct {
	types []mdl.SupportedCertificateTypeDtoV3
	err   error
	got   *mdl.CertificateTypesRequestDtoV3
	calls int
}

func (s *certificateTypesStub) CertificateTypes(_ context.Context, req *mdl.CertificateTypesRequestDtoV3) ([]mdl.SupportedCertificateTypeDtoV3, error) {
	s.calls++
	s.got = req
	return s.types, s.err
}

func certificateTypesServer(t *testing.T, opts ...authority.Option) *httptest.Server {
	t.Helper()
	h, err := authority.NewHandler(stubProvider{}, opts...)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	c, err := shared.New(
		shared.WithInfo(shared.Info{ID: "types", Name: "types", Version: "0.0.1"}),
		shared.Register(h),
	)
	if err != nil {
		t.Fatalf("shared.New: %v", err)
	}
	srv := httptest.NewServer(c.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func postCertificateTypes(t *testing.T, srv *httptest.Server, body string) (int, string) {
	t.Helper()
	resp, err := http.Post(srv.URL+certificateTypesPath, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, strings.TrimSpace(string(raw))
}

func TestCertificateTypes_NotMountedWithoutTheOption(t *testing.T) {
	srv := certificateTypesServer(t)

	status, _ := postCertificateTypes(t, srv, `{"authorityAttributes":[]}`)

	if status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 so that Core takes the authority for X.509 only", status)
	}
}

func TestCertificateTypes_ListsTheTypesTheProviderGives(t *testing.T) {
	stub := &certificateTypesStub{types: []mdl.SupportedCertificateTypeDtoV3{{CertificateType: mdl.CERTIFICATETYPE_CVC}}}
	srv := certificateTypesServer(t, authority.WithCertificateTypes(stub))

	status, body := postCertificateTypes(t, srv, `{"authorityAttributes":[]}`)

	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", status, body)
	}
	if body != `[{"certificateType":"CVC"}]` {
		t.Fatalf("body = %s", body)
	}
}

func TestCertificateTypes_AnswersAnEmptyArray_WhenTheProviderGivesNoType(t *testing.T) {
	srv := certificateTypesServer(t, authority.WithCertificateTypes(&certificateTypesStub{}))

	status, body := postCertificateTypes(t, srv, `{"authorityAttributes":[]}`)

	if status != http.StatusOK || body != `[]` {
		t.Fatalf("status = %d body = %s, want 200 and [] (X.509 only)", status, body)
	}
}

func TestCertificateTypes_HandsTheProviderTheAttributesOfTheRequest(t *testing.T) {
	stub := &certificateTypesStub{}
	srv := certificateTypesServer(t, authority.WithCertificateTypes(stub))

	postCertificateTypes(t, srv, `{"authorityAttributes":[{"version":"v3","name":"url","uuid":"00000000-0000-0000-0000-000000000001","contentType":"string","content":[]}],"raProfileAttributes":[]}`)

	if stub.calls != 1 || stub.got == nil || len(stub.got.AuthorityAttributes) != 1 {
		t.Fatalf("provider calls = %d request = %+v, want one call with the authority attributes", stub.calls, stub.got)
	}
}

func TestCertificateTypes_HandsTheProviderTheRAProfileScope(t *testing.T) {
	const authorityOnly = `{"authorityAttributes":[]}`
	const emptyRAProfile = `{"authorityAttributes":[],"raProfileAttributes":[]}`
	const oneRAProfileAttribute = `{"authorityAttributes":[],"raProfileAttributes":[{"version":"v3","name":"ca","uuid":"00000000-0000-0000-0000-000000000002","contentType":"string","content":[]}]}`
	tests := []struct {
		name        string
		body        string
		wantNil     bool
		wantEntries int
	}{
		{"omitted", authorityOnly, true, 0},
		{"explicit empty array", emptyRAProfile, false, 0},
		{"one attribute", oneRAProfileAttribute, false, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stub := &certificateTypesStub{}
			srv := certificateTypesServer(t, authority.WithCertificateTypes(stub))

			postCertificateTypes(t, srv, tc.body)

			if stub.got == nil {
				t.Fatal("provider was not called")
			}
			if (stub.got.RaProfileAttributes == nil) != tc.wantNil {
				t.Fatalf("RaProfileAttributes nil = %t, want %t", stub.got.RaProfileAttributes == nil, tc.wantNil)
			}
			if len(stub.got.RaProfileAttributes) != tc.wantEntries {
				t.Fatalf("RaProfileAttributes has %d entries, want %d", len(stub.got.RaProfileAttributes), tc.wantEntries)
			}
		})
	}
}

func TestCertificateTypes_KeepsEachTypeOnce_WhenTheProviderListsMixedTypesWithARepeat(t *testing.T) {
	stub := &certificateTypesStub{types: []mdl.SupportedCertificateTypeDtoV3{
		{CertificateType: mdl.CERTIFICATETYPE_CVC},
		{CertificateType: mdl.CERTIFICATETYPE_X_509},
		{CertificateType: mdl.CERTIFICATETYPE_CVC},
	}}
	srv := certificateTypesServer(t, authority.WithCertificateTypes(stub))

	_, body := postCertificateTypes(t, srv, `{"authorityAttributes":[]}`)

	want := `[{"certificateType":"CVC"},{"certificateType":"X.509"}]`
	if body != want {
		t.Fatalf("body = %s, want %s", body, want)
	}
}

func TestCertificateTypes_LeavesOutATypeTheProviderListsTwice(t *testing.T) {
	stub := &certificateTypesStub{types: []mdl.SupportedCertificateTypeDtoV3{
		{CertificateType: mdl.CERTIFICATETYPE_CVC},
		{CertificateType: mdl.CERTIFICATETYPE_CVC},
	}}
	srv := certificateTypesServer(t, authority.WithCertificateTypes(stub))

	_, body := postCertificateTypes(t, srv, `{"authorityAttributes":[]}`)

	var listed []map[string]string
	if err := json.Unmarshal([]byte(body), &listed); err != nil {
		t.Fatalf("body %s is no JSON array: %v", body, err)
	}
	if len(listed) != 1 {
		t.Fatalf("listed %d types, want the type once: Core refuses a response that lists a type twice", len(listed))
	}
}

func TestCertificateTypes_RendersTheErrorOfTheProvider(t *testing.T) {
	stub := &certificateTypesStub{err: authority.ErrConnectionFailed}
	srv := certificateTypesServer(t, authority.WithCertificateTypes(stub))

	status, body := postCertificateTypes(t, srv, `{"authorityAttributes":[]}`)

	if status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", status)
	}
	var problem map[string]any
	if err := json.Unmarshal([]byte(body), &problem); err != nil {
		t.Fatalf("body %s is not one JSON document: %v", body, err)
	}
	if problem["errorCode"] != "CONNECTION_FAILED" {
		t.Fatalf("problem = %s, want the code CONNECTION_FAILED", body)
	}
}

func TestCertificateTypes_RefusesARequestThatIsNotValid_WithoutCallingTheProvider(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus int
	}{
		{"malformed JSON", `{not json`, http.StatusBadRequest},
		{"authorityAttributes missing", `{"raProfileAttributes":[]}`, http.StatusUnprocessableEntity},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stub := &certificateTypesStub{}
			srv := certificateTypesServer(t, authority.WithCertificateTypes(stub))

			status, _ := postCertificateTypes(t, srv, tc.body)

			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d", status, tc.wantStatus)
			}
			if stub.calls != 0 {
				t.Fatalf("provider was called %d times, want none", stub.calls)
			}
		})
	}
}

func TestWithCertificateTypes_RefusesANilProvider(t *testing.T) {
	_, err := authority.NewHandler(stubProvider{}, authority.WithCertificateTypes(nil))

	if err == nil {
		t.Fatal("NewHandler accepted a nil certificate types provider")
	}
}
