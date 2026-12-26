package shared

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeJSONDataAfterFirstValue(t *testing.T) {
	const (
		value    = `{"level":"ERROR"}`
		maxBytes = 64
	)
	overLimit := strings.Repeat(" ", maxBytes)

	tests := []struct {
		name     string
		trailing string
		wantCode string // empty when the body is accepted
	}{
		{name: "nothing"},
		{name: "whitespace", trailing: " \t\r\n"},
		{name: "whitespace up to the limit", trailing: strings.Repeat(" ", maxBytes-len(value))},
		{name: "closing brace", trailing: `}`, wantCode: "INVALID_JSON"},
		{name: "closing bracket", trailing: `]`, wantCode: "INVALID_JSON"},
		{name: "closing brace after whitespace", trailing: "\n }", wantCode: "INVALID_JSON"},
		{name: "second value", trailing: `{"level":"INFO"}`, wantCode: "INVALID_JSON"},
		{name: "incomplete second value", trailing: `{"level"`, wantCode: "INVALID_JSON"},
		{name: "text that is not JSON", trailing: `x`, wantCode: "INVALID_JSON"},
		{name: "whitespace over the limit", trailing: overLimit, wantCode: "BODY_TOO_LARGE"},
		{name: "closing brace beyond the limit", trailing: overLimit + `}`, wantCode: "BODY_TOO_LARGE"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(value+tc.trailing))
			var dst struct {
				Level string `json:"level"`
			}
			err := DecodeJSON(httptest.NewRecorder(), req, &dst, maxBytes, true)

			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("DecodeJSON() error = %v, want nil", err)
				}
				if dst.Level != "ERROR" {
					t.Errorf("level = %q, want ERROR", dst.Level)
				}
				return
			}
			if err == nil {
				t.Fatalf("DecodeJSON() accepted the body, want %s", tc.wantCode)
			}
			body, rec := decodeProblem(t, err, "")
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
			}
			if body["errorCode"] != tc.wantCode {
				t.Errorf("errorCode = %v, want %s", body["errorCode"], tc.wantCode)
			}
		})
	}
}
