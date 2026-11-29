package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/davfer/gorfc/iana"
	"github.com/davfer/gorfc/oauth/grant"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7636"
	"github.com/davfer/gorfc/rfc8176"
	"github.com/davfer/gorfc/rfc8707"
	"github.com/davfer/gorfc/rfc9110"
)

func doPostForm(t *testing.T, handler http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set(rfc9110.HeaderContentType, iana.MediaTypeFormUrlEncoded)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestFirstPartyFlow_WithCustomPKCEAndResourceIndicators(t *testing.T) {
	srv, err := NewFirstPartyServer()
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	// 1. Generate a RFC 7636 code_verifier and compute a custom "S512" code_challenge
	verifier, err := rfc7636.GenerateCodeVerifier()
	if err != nil {
		t.Fatalf("failed to generate code_verifier: %v", err)
	}
	challenge, err := srv.pkce.ComputeCodeChallenge(verifier, "S512")
	if err != nil {
		t.Fatalf("failed to compute S512 challenge: %v", err)
	}

	// 2. Verify that an unrecognized RFC 8707 resource is rejected with invalid_target
	badResForm := url.Values{
		"client_id":                     {"native-mobile-app"},
		"response_type":                 {rfc6749.ResponseTypeCode},
		"username":                      {"alice"},
		"password":                      {"wonderland"},
		rfc7636.ParamCodeChallenge:       {challenge},
		rfc7636.ParamCodeChallengeMethod: {"S512"},
		rfc8707.ParamResource:           {"https://untrusted.example.com/v1"},
	}
	resp := doPostForm(t, srv, "/oauth2/challenge", badResForm)
	if resp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid_target, got %d", resp.Code)
	}
	var errResp rfc6749.ErrorResponse
	if err := json.NewDecoder(resp.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to decode error response: %v", err)
	}
	if errResp.Error != rfc8707.ErrInvalidTarget {
		t.Fatalf("expected error %q, got %q", rfc8707.ErrInvalidTarget, errResp.Error)
	}

	// 3. Step 1 of Challenge: Present username + password + PKCE (S512) + valid RFC 8707 resources
	step1Form := url.Values{
		"client_id":                     {"native-mobile-app"},
		"response_type":                 {rfc6749.ResponseTypeCode},
		"scope":                         {"read write"},
		"username":                      {"alice"},
		"password":                      {"wonderland"},
		rfc7636.ParamCodeChallenge:       {challenge},
		rfc7636.ParamCodeChallengeMethod: {"S512"},
		rfc8707.ParamResource:           {"https://api.example.com/v1 https://payments.example.com/v1"},
	}
	resp1 := doPostForm(t, srv, "/oauth2/challenge", step1Form)
	if resp1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 insufficient_authorization on step 1, got %d", resp1.Code)
	}

	var step1Err grant.AuthorizationChallengeError
	if err := json.NewDecoder(resp1.Body).Decode(&step1Err); err != nil {
		t.Fatalf("failed to decode step 1 response: %v", err)
	}
	if step1Err.ErrorCode != grant.ErrInsufficientAuthorization || step1Err.AuthSession == "" {
		t.Fatalf("unexpected step 1 challenge response: %+v", step1Err)
	}

	// 4. Step 2 of Challenge: Submit auth_session + OTP code
	step2Form := url.Values{
		"response_type": {rfc6749.ResponseTypeCode},
		"auth_session":  {step1Err.AuthSession},
		"otp":           {"123456"},
	}
	resp2 := doPostForm(t, srv, "/oauth2/challenge", step2Form)
	if resp2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on step 2, got %d", resp2.Code)
	}

	var codeResp grant.AuthorizationChallengeResponse
	if err := json.NewDecoder(resp2.Body).Decode(&codeResp); err != nil {
		t.Fatalf("failed to decode step 2 response: %v", err)
	}
	if codeResp.AuthorizationCode == "" {
		t.Fatalf("expected non-empty authorization_code")
	}

	// 5. Exchange code at Token Endpoint with PKCE code_verifier and RFC 8707 downscoped resource
	tokenForm := url.Values{
		"grant_type":              {rfc6749.GrantTypeAuthorizationCode},
		"client_id":               {"native-mobile-app"},
		"code":                    {codeResp.AuthorizationCode},
		rfc7636.ParamCodeVerifier: {verifier},
		rfc8707.ParamResource:     {"https://payments.example.com/v1"},
	}
	tokenHTTPResp := doPostForm(t, srv, "/oauth2/token", tokenForm)
	if tokenHTTPResp.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from token endpoint, got %d: %s", tokenHTTPResp.Code, tokenHTTPResp.Body.String())
	}

	var tokenResp rfc6749.TokenResponse
	if err := json.NewDecoder(tokenHTTPResp.Body).Decode(&tokenResp); err != nil {
		t.Fatalf("failed to decode token response: %v", err)
	}
	if tokenResp.AccessToken == "" {
		t.Fatalf("expected non-empty access_token")
	}

	// 6. Call Protected Resource Endpoint with Bearer token and verify audience & AMR claims
	apiReq := httptest.NewRequest(http.MethodGet, "/api/v1/resource", nil)
	apiReq.Header.Set(rfc9110.HeaderAuthorization, "Bearer "+tokenResp.AccessToken)
	apiResp := httptest.NewRecorder()
	srv.ServeHTTP(apiResp, apiReq)
	if apiResp.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from protected resource, got %d", apiResp.Code)
	}

	var body map[string]any
	if err := json.NewDecoder(apiResp.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode api response: %v", err)
	}
	claims, _ := body["claims"].(map[string]any)
	if claims["sub"] != "user-alice-01" {
		t.Fatalf("expected sub=user-alice-01, got %v", claims["sub"])
	}
	if claims["aud"] != "https://payments.example.com/v1" {
		t.Fatalf("expected downscoped aud=https://payments.example.com/v1, got %v", claims["aud"])
	}

	amrSlice, _ := claims["amr"].([]any)
	if len(amrSlice) != 3 || amrSlice[0] != rfc8176.AMRPwd || amrSlice[1] != rfc8176.AMROtp || amrSlice[2] != rfc8176.AMRMfa {
		t.Fatalf("unexpected amr claim: %v", amrSlice)
	}
}
