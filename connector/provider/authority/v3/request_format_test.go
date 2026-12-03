package authority_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	mdl "github.com/OmniTrustILM/go-sdk/connector/model/authority/v3"
	authority "github.com/OmniTrustILM/go-sdk/connector/provider/authority/v3"
	"github.com/OmniTrustILM/go-sdk/connector/shared"
)

// formatRecorder keeps the request format that reaches the provider.
type formatRecorder struct {
	stubProvider
	issued  *mdl.CertificateRequestFormat
	renewed *mdl.CertificateRequestFormat
}

func (r *formatRecorder) Issue(_ context.Context, req *mdl.CertificateSignRequestDtoV3) (*mdl.CertificateDataResponseDtoV3, bool, error) {
	r.issued = req.Format
	return mdl.NewCertificateDataResponseDtoV3(), false, nil
}

func (r *formatRecorder) Renew(_ context.Context, req *mdl.CertificateRenewRequestDtoV3) (*mdl.CertificateDataResponseDtoV3, bool, error) {
	r.renewed = req.Format
	return mdl.NewCertificateDataResponseDtoV3(), false, nil
}

func formatServer(t *testing.T, provider authority.Provider) *httptest.Server {
	t.Helper()
	h, err := authority.NewHandler(provider)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	c, err := shared.New(
		shared.WithInfo(shared.Info{ID: "format", Name: "format", Version: "0.0.1"}),
		shared.Register(h),
	)
	if err != nil {
		t.Fatalf("shared.New: %v", err)
	}
	srv := httptest.NewServer(c.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func TestIssue_HandsTheProviderTheCvcFormat(t *testing.T) {
	recorder := &formatRecorder{}
	srv := formatServer(t, recorder)

	resp, err := http.Post(srv.URL+"/v3/authorityProvider/certificates/issue", "application/json",
		strings.NewReader(`{"authorityAttributes":[],"raProfileAttributes":[],"request":"AQID","format":"cvc"}`))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if recorder.issued == nil || *recorder.issued != mdl.CERTIFICATEREQUESTFORMAT_CVC {
		t.Fatalf("provider got format %v, want cvc", recorder.issued)
	}
}

func TestRenew_HandsTheProviderTheCvcFormat(t *testing.T) {
	recorder := &formatRecorder{}
	srv := formatServer(t, recorder)

	resp, err := http.Post(srv.URL+"/v3/authorityProvider/certificates/renew", "application/json",
		strings.NewReader(`{"authorityAttributes":[],"raProfileAttributes":[],"existingCertificate":"AQID","request":"AQID","format":"cvc"}`))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if recorder.renewed == nil || *recorder.renewed != mdl.CERTIFICATEREQUESTFORMAT_CVC {
		t.Fatalf("provider got format %v, want cvc", recorder.renewed)
	}
}
