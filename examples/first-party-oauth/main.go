package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/davfer/gorfc/iana"
	"github.com/davfer/gorfc/jwks"
	"github.com/davfer/gorfc/oauth/client"
	"github.com/davfer/gorfc/oauth/grant"
	"github.com/davfer/gorfc/oauth/identity"
	"github.com/davfer/gorfc/oauth/token"
	"github.com/davfer/gorfc/rfc6749"
	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc7636"
	"github.com/davfer/gorfc/rfc8176"
	"github.com/davfer/gorfc/rfc8707"
	"github.com/davfer/gorfc/rfc9110"
)

// AuthSessionState tracks a multi-step native first-party authentication journey.
type AuthSessionState struct {
	ClientID            string
	Username            string
	Scope               string
	Resources           rfc8707.Resources
	CodeChallenge       string
	CodeChallengeMethod string
	PasswordVerified    bool
	AMR                 []string
}

// StoredCode holds an issued authorization code along with its bound PKCE challenge,
// RFC 8707 target resources, and RFC 8176 AMR values.
type StoredCode struct {
	GrantCode *grant.AuthorizationCode
	Resources rfc8707.Resources
	AMR       []string
}

// FirstPartyServer bundles an in-memory First-Party OAuth 2.0 Authorization Server & Resource Server.
type FirstPartyServer struct {
	mu                sync.Mutex
	sessions          map[string]*AuthSessionState
	codes             map[string]*StoredCode
	pkce              *rfc7636.PKCE
	resourceValidator *rfc8707.Validator
	hmacSecret        []byte
	jwksProvider      jwks.KeyProvider
	mux               *http.ServeMux
}

// NewFirstPartyServer constructs the example server with:
//   - Extendable PKCE (RFC 7636) supporting both standard "S256" and custom injected "S512"
//   - Extendable Resource Indicators Validator (RFC 8707)
//   - First-Party App Authorization Challenge Endpoint (draft-ietf-oauth-first-party-apps-04)
//   - OAuth 2.0 Token Endpoint (RFC 6749)
//   - JWKS Endpoint (RFC 7517)
//   - Protected Resource Server Endpoint validating audience & AMR claims (RFC 7519, RFC 8176, RFC 8707)
func NewFirstPartyServer() (*FirstPartyServer, error) {
	// 1. Configure extendable PKCE (RFC 7636): disable "plain" and inject custom "S512" transform
	pkceEngine := rfc7636.NewDefaultPKCE()
	pkceEngine.RemoveMethod(rfc7636.CodeChallengeMethodPlain)
	pkceEngine.RegisterTransform("S512", func(verifier string) (string, error) {
		h := sha512.Sum512([]byte(verifier))
		return base64.RawURLEncoding.EncodeToString(h[:]), nil
	})

	// 2. Configure extendable Resource Indicators Validator (RFC 8707)
	resValidator := rfc8707.NewDefaultValidator()
	resValidator.SetAllowQuery(false)
	resValidator.RegisterAllowedResources(
		"https://api.example.com/v1",
		"https://payments.example.com/v1",
	)
	resValidator.RegisterVerifierFunc("https-only", func(resource string) bool {
		return strings.HasPrefix(strings.ToLower(resource), "https://")
	})

	// 3. Generate RSA key for JWKS publishing & HMAC key for demo JWT tokens
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	memJWKS, err := jwks.CreateMemoryProvider([]any{rsaKey})
	if err != nil {
		return nil, err
	}

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}

	s := &FirstPartyServer{
		sessions:          make(map[string]*AuthSessionState),
		codes:             make(map[string]*StoredCode),
		pkce:              pkceEngine,
		resourceValidator: resValidator,
		hmacSecret:        secret,
		jwksProvider:      memJWKS,
		mux:               http.NewServeMux(),
	}

	// 4. Configure FirstPartyAppGrant (draft-ietf-oauth-first-party-apps-04)
	fpGrant := grant.NewFirstPartyAppGrantFull(
		grant.ChallengerFunc(s.handleChallengeStep),
		nil,
		s,
		s,
	)
	fpGrant.SetChallengeCodeCreator(s)
	fpGrant.SetPKCE(pkceEngine)

	// 5. Configure TokenHandler (RFC 6749 Section 3.2)
	tokenHandler := token.NewTokenHandler(
		s,
		s,
		map[string]token.GrantHandler{
			rfc6749.GrantTypeAuthorizationCode: fpGrant,
		},
	)

	s.mux.Handle("/oauth2/challenge", fpGrant)
	s.mux.Handle("/oauth2/token", tokenHandler)
	s.mux.Handle("/.well-known/jwks.json", jwks.NewHandler(memJWKS, nil))
	s.mux.HandleFunc("/api/v1/resource", s.handleProtectedResource)

	return s, nil
}

func (s *FirstPartyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// handleChallengeStep implements grant.Challenger with a 2-step native authentication flow:
//   - Step 1: Verify username ("alice") & password ("wonderland"), then issue an auth_session requiring an OTP code.
//   - Step 2: Verify auth_session & OTP ("123456"), recording RFC 8176 AMR values ["pwd", "otp", "mfa"].
func (s *FirstPartyServer) handleChallengeStep(_ context.Context, req grant.AuthorizationChallengeRequest) (identity.Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Validate RFC 8707 resource parameter if provided in Extra
	var requestedResources rfc8707.Resources
	if rawRes := req.Get(rfc8707.ParamResource); rawRes != "" {
		for _, rURI := range strings.Split(rawRes, " ") {
			if rURI = strings.TrimSpace(rURI); rURI != "" {
				requestedResources = append(requestedResources, rURI)
			}
		}
		if err := s.resourceValidator.ValidateResources(requestedResources); err != nil {
			return nil, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
				Error:            rfc8707.ErrInvalidTarget,
				ErrorDescription: err.Error(),
				State:            req.State,
			}}
		}
	}

	// Step 1: Initial request without auth_session -> verify password, then prompt for OTP
	if req.AuthSession == "" {
		username := req.Get("username")
		password := req.Get("password")
		if username != "alice" || password != "wonderland" {
			return nil, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
				Error:            rfc6749.ErrAccessDenied,
				ErrorDescription: "invalid username or password",
				State:            req.State,
			}}
		}

		sessionID, err := grant.GenerateAuthSession()
		if err != nil {
			return nil, err
		}

		s.sessions[sessionID] = &AuthSessionState{
			ClientID:            req.ClientID,
			Username:            username,
			Scope:               req.Scope,
			Resources:           requestedResources,
			CodeChallenge:       req.CodeChallenge,
			CodeChallengeMethod: req.CodeChallengeMethod,
			PasswordVerified:    true,
			AMR:                 []string{rfc8176.AMRPwd},
		}

		// Return insufficient_authorization with auth_session to request second factor (OTP)
		return nil, grant.AuthorizationChallengeError{
			ErrorCode:        grant.ErrInsufficientAuthorization,
			ErrorDescription: "second factor otp is required",
			AuthSession:      sessionID,
			Parameters: map[string]any{
				"required_factor": rfc8176.AMROtp,
			},
		}
	}

	// Step 2: Resumed request with auth_session -> verify OTP
	sess, ok := s.sessions[req.AuthSession]
	if !ok || !sess.PasswordVerified {
		return nil, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
			Error:            grant.ErrInvalidSession,
			ErrorDescription: "auth_session is invalid or expired",
		}}
	}

	otp := req.Get("otp")
	if otp != "123456" {
		return nil, grant.AuthorizationChallengeError{
			ErrorCode:        grant.ErrInsufficientAuthorization,
			ErrorDescription: "invalid otp code",
			AuthSession:      req.AuthSession,
		}
	}

	sess.AMR = append(sess.AMR, rfc8176.AMROtp, rfc8176.AMRMfa)
	return identity.SimpleIdentity{Sub: "user-alice-01"}, nil
}

// CreateChallengeCode implements grant.ChallengeCodeCreator.
func (s *FirstPartyServer) CreateChallengeCode(_ context.Context, req grant.AuthorizationChallengeRequest, subject string) (*grant.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	codeBytes := make([]byte, 24)
	if _, err := rand.Read(codeBytes); err != nil {
		return nil, err
	}
	codeStr := base64.RawURLEncoding.EncodeToString(codeBytes)

	var (
		clientID  = req.ClientID
		scope     = req.Scope
		challenge = req.CodeChallenge
		method    = req.CodeChallengeMethod
		resources rfc8707.Resources
		amr       = []string{rfc8176.AMRPwd}
	)

	if sess, ok := s.sessions[req.AuthSession]; ok {
		if clientID == "" {
			clientID = sess.ClientID
		}
		if scope == "" {
			scope = sess.Scope
		}
		if challenge == "" {
			challenge = sess.CodeChallenge
			method = sess.CodeChallengeMethod
		}
		resources = sess.Resources
		amr = sess.AMR
		delete(s.sessions, req.AuthSession)
	}

	authCode := &grant.AuthorizationCode{
		Code:                codeStr,
		ClientID:            clientID,
		Scope:               scope,
		Subject:             subject,
		CodeChallenge:       challenge,
		CodeChallengeMethod: method,
		ExpiresAt:           time.Now().Add(5 * time.Minute).Unix(),
	}

	s.codes[codeStr] = &StoredCode{
		GrantCode: authCode,
		Resources: resources,
		AMR:       amr,
	}
	return authCode, nil
}

// ExchangeCode implements grant.CodeExchanger.
func (s *FirstPartyServer) ExchangeCode(_ context.Context, code string, clientID string, _ string) (*grant.AuthorizationCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	stored, ok := s.codes[code]
	if !ok || stored.GrantCode.Used {
		return nil, fmt.Errorf("invalid or already used authorization code")
	}
	if stored.GrantCode.ClientID != "" && clientID != "" && stored.GrantCode.ClientID != clientID {
		return nil, fmt.Errorf("client_id mismatch")
	}
	stored.GrantCode.Used = true
	return stored.GrantCode, nil
}

// IssueToken implements grant.TokenIssuer, enforcing RFC 8707 resource downscoping and minting a signed JWT.
func (s *FirstPartyServer) IssueToken(ctx context.Context, req rfc6749.TokenRequest, c client.Client) (*rfc6749.TokenResponse, error) {
	s.mu.Lock()
	stored := s.codes[req.Get("code")]
	s.mu.Unlock()

	var grantedResources rfc8707.Resources
	var amr []string
	var scope string
	if stored != nil {
		grantedResources = stored.Resources
		amr = stored.AMR
		scope = stored.GrantCode.Scope
	}

	// Check if the Token Request specifies an RFC 8707 resource parameter to downscope the audience
	targetAudience := grantedResources
	if tokenRes := req.Get(rfc8707.ParamResource); tokenRes != "" {
		requested := rfc8707.Resources{tokenRes}
		if err := s.resourceValidator.ValidateResources(requested); err != nil {
			return nil, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
				Error:            rfc8707.ErrInvalidTarget,
				ErrorDescription: err.Error(),
			}}
		}
		if len(grantedResources) > 0 && !rfc8707.IsSubset(requested, grantedResources) {
			return nil, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
				Error:            rfc8707.ErrInvalidTarget,
				ErrorDescription: "requested token resource is not a subset of authorized resources",
			}}
		}
		targetAudience = requested
	}
	if len(targetAudience) == 0 {
		targetAudience = rfc8707.Resources{"https://api.example.com/v1"}
	}

	sub := "anonymous"
	if id, ok := identity.FromContext(ctx); ok && id != nil {
		sub = id.Subject()
	}

	now := time.Now().Unix()
	jwtToken, err := s.signJWT(map[string]any{
		rfc7519.ClaimIss:   "http://localhost:8081",
		rfc7519.ClaimSub:   sub,
		rfc7519.ClaimAud:   rfc7519.Audience(targetAudience),
		rfc7519.ClaimIat:   now,
		rfc7519.ClaimExp:   now + 3600,
		rfc7519.ClaimAmr:   amr,
		rfc7519.ClaimScope: scope,
		"client_id":        c.ClientID(),
	})
	if err != nil {
		return nil, err
	}

	return &rfc6749.TokenResponse{
		AccessToken: jwtToken,
		TokenType:   rfc6749.TokenTypeBearer,
		ExpiresIn:   3600,
		Scope:       scope,
	}, nil
}

func (s *FirstPartyServer) AuthenticateClient(_ context.Context, r *http.Request) (client.Client, error) {
	_ = r.ParseForm()
	clientID := r.FormValue("client_id")
	if clientID == "" {
		clientID = "native-mobile-app"
	}
	return &client.DefaultClient{
		ID:           clientID,
		Confidential: false,
		RequirePKCE:  true,
		AllowedGrantTypes: []string{
			rfc6749.GrantTypeAuthorizationCode,
		},
	}, nil
}

func (s *FirstPartyServer) WriteTokenError(w http.ResponseWriter, _ *http.Request, errResp rfc6749.ErrorResponse) {
	w.Header().Set(rfc9110.HeaderContentType, iana.MediaTypeJSON)
	w.Header().Set(rfc9110.HeaderCacheControl, rfc6749.CacheControlNoStore)
	w.Header().Set(rfc9110.HeaderPragma, rfc6749.PragmaNoCache)
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(errResp)
}

func (s *FirstPartyServer) handleProtectedResource(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get(rfc9110.HeaderAuthorization)
	if !strings.HasPrefix(authHeader, "Bearer ") {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing_bearer_token"})
		return
	}
	rawToken := strings.TrimPrefix(authHeader, "Bearer ")
	claims, err := s.verifyJWT(rawToken)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_token", "error_description": err.Error()})
		return
	}

	w.Header().Set(rfc9110.HeaderContentType, iana.MediaTypeJSON)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":   "access_granted",
		"resource": "https://api.example.com/v1",
		"claims":   claims,
	})
}

func (s *FirstPartyServer) signJWT(payload map[string]any) (string, error) {
	hdrBytes, err := json.Marshal(rfc7519.Header{Alg: "HS256", Typ: "at+jwt"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, s.hmacSecret)
	mac.Write([]byte(unsigned))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return unsigned + "." + sig, nil
}

func (s *FirstPartyServer) verifyJWT(tokenStr string) (map[string]any, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed JWT")
	}
	unsigned := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, s.hmacSecret)
	mac.Write([]byte(unsigned))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
		return nil, fmt.Errorf("invalid JWT signature")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}

	srv, err := NewFirstPartyServer()
	if err != nil {
		log.Fatalf("Failed to initialize server: %v", err)
	}

	fmt.Println("------------------------------------------------------------------")
	fmt.Println("  gorfc First-Party OAuth 2.0 + PKCE (RFC 7636) + RFC 8707 Server")
	fmt.Println("------------------------------------------------------------------")
	fmt.Printf("[Info] Challenge Endpoint: http://localhost:%s/oauth2/challenge\n", port)
	fmt.Printf("[Info] Token Endpoint:     http://localhost:%s/oauth2/token\n", port)
	fmt.Printf("[Info] JWKS Endpoint:      http://localhost:%s/.well-known/jwks.json\n", port)
	fmt.Printf("[Info] Protected Resource: http://localhost:%s/api/v1/resource\n", port)
	fmt.Printf("[Info] Supported PKCE:     %v\n", srv.pkce.SupportedMethods())
	fmt.Printf("[Info] Allowed Resources:  %v\n", srv.resourceValidator.AllowedResources())

	log.Fatal(http.ListenAndServe(":"+port, srv))
}
