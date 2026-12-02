package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/policy"
)

func TestWriteErrIncludesStableStatusCode(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{http.StatusBadRequest, api.ErrCodeBadRequest},
		{http.StatusUnauthorized, api.ErrCodeUnauthorized},
		{http.StatusForbidden, api.ErrCodeForbidden},
		{http.StatusNotFound, api.ErrCodeNotFound},
		{http.StatusConflict, api.ErrCodeConflict},
		{http.StatusTooManyRequests, api.ErrCodeTooManyRequests},
		{http.StatusBadGateway, api.ErrCodeBadGateway},
		{http.StatusMethodNotAllowed, api.ErrCodeMethodNotAllowed},
		{http.StatusInternalServerError, api.ErrCodeInternal},
	} {
		t.Run(tc.want, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeErr(rec, tc.status, "diagnostic")
			got := decode[api.ErrorResponse](t, rec)
			if got.Code != tc.want || got.Error != "diagnostic" {
				t.Fatalf("got %+v, want code=%q", got, tc.want)
			}
		})
	}
}

func TestWriteErrCauseUsesPolicyCode(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErrCause(rec, http.StatusForbidden, policy.ErrNoPrincipals)
	got := decode[api.ErrorResponse](t, rec)
	if got.Code != api.ErrCodeNoPrincipals {
		t.Fatalf("code %q, want %q", got.Code, api.ErrCodeNoPrincipals)
	}
}

func TestWriteErrParamsRoundTripsParams(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErrParams(rec, http.StatusBadRequest, api.ErrCodeDeviceNotFound, "fallback", map[string]string{"device_id": "d1"})
	got := decode[api.ErrorResponse](t, rec)
	if got.Params["device_id"] != "d1" {
		t.Fatalf("params %+v", got.Params)
	}
}
