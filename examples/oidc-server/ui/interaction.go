package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	oauthAuthz "github.com/davfer/gorfc/oauth/authorize"
	"github.com/davfer/gorfc/rfc6749"
)

// HTMLInteractionHandler serves a sleek, glassmorphism HTML Login & Consent UI.
type HTMLInteractionHandler struct{}

var _ oauthAuthz.HumanInteractionHandler = (*HTMLInteractionHandler)(nil)

// NewHTMLInteractionHandler creates a new HTML login & consent interaction handler.
func NewHTMLInteractionHandler() *HTMLInteractionHandler {
	return &HTMLInteractionHandler{}
}

// HandleInteraction renders the HTML Login & Consent page when human interaction is required.
func (h *HTMLInteractionHandler) HandleInteraction(w http.ResponseWriter, r *http.Request, authReq rfc6749.AuthorizationRequest) {
	// If POST submission from the login form
	if r.Method == http.MethodPost && r.URL.Path == "/login" {
		_ = r.ParseForm()
		email := r.FormValue("email")
		clientID := r.FormValue("client_id")
		redirectURI := r.FormValue("redirect_uri")
		scope := r.FormValue("scope")
		state := r.FormValue("state")
		responseType := r.FormValue("response_type")

		// Set session cookie
		http.SetCookie(w, &http.Cookie{
			Name:     "gorfc_session",
			Value:    "user-1001", // Demo Alice Smith
			Path:     "/",
			HttpOnly: true,
			Expires:  time.Now().Add(24 * time.Hour),
		})

		// Redirect back to authorize endpoint
		u, _ := url.Parse("/authorize")
		q := u.Query()
		q.Set("client_id", clientID)
		q.Set("redirect_uri", redirectURI)
		q.Set("response_type", responseType)
		q.Set("scope", scope)
		q.Set("state", state)
		if email != "" {
			q.Set("sub", "user-1001")
		}
		u.RawQuery = q.Encode()

		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>gorfc OIDC - Sign In & Authorize</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <style>
    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
      font-family: 'Outfit', -apple-system, BlinkMacSystemFont, sans-serif;
    }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      background: linear-gradient(135deg, #0f172a 0%%, #1e1b4b 50%%, #311042 100%%);
      color: #f8fafc;
      padding: 1.5rem;
    }
    .card {
      background: rgba(30, 41, 59, 0.7);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      border: 1px solid rgba(255, 255, 255, 0.1);
      border-radius: 24px;
      width: 100%%;
      max-width: 440px;
      padding: 2.5rem;
      box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
      animation: fadeIn 0.4s ease-out;
    }
    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(12px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 2rem;
    }
    .brand-icon {
      width: 42px;
      height: 42px;
      background: linear-gradient(135deg, #6366f1 0%%, #a855f7 100%%);
      border-radius: 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 700;
      font-size: 1.25rem;
      box-shadow: 0 4px 12px rgba(99, 102, 241, 0.4);
    }
    .brand-title {
      font-size: 1.25rem;
      font-weight: 600;
      letter-spacing: -0.02em;
    }
    .brand-subtitle {
      font-size: 0.85rem;
      color: #94a3b8;
    }
    h2 {
      font-size: 1.5rem;
      font-weight: 600;
      margin-bottom: 0.5rem;
      letter-spacing: -0.02em;
    }
    p.desc {
      color: #94a3b8;
      font-size: 0.925rem;
      margin-bottom: 1.5rem;
      line-height: 1.5;
    }
    .client-badge {
      background: rgba(99, 102, 241, 0.15);
      border: 1px solid rgba(99, 102, 241, 0.3);
      color: #c084fc;
      padding: 0.5rem 0.75rem;
      border-radius: 8px;
      font-size: 0.85rem;
      font-weight: 500;
      display: inline-block;
      margin-bottom: 1.5rem;
    }
    .form-group {
      margin-bottom: 1.25rem;
    }
    label {
      display: block;
      font-size: 0.85rem;
      font-weight: 500;
      color: #cbd5e1;
      margin-bottom: 0.5rem;
    }
    input[type="email"], input[type="password"] {
      width: 100%%;
      padding: 0.75rem 1rem;
      background: rgba(15, 23, 42, 0.6);
      border: 1px solid rgba(255, 255, 255, 0.1);
      border-radius: 12px;
      color: #fff;
      font-size: 0.95rem;
      outline: none;
      transition: border-color 0.2s;
    }
    input:focus {
      border-color: #a855f7;
    }
    .scopes-list {
      background: rgba(15, 23, 42, 0.4);
      border-radius: 12px;
      padding: 1rem;
      margin-bottom: 1.5rem;
    }
    .scope-item {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 0.875rem;
      color: #e2e8f0;
      margin-bottom: 0.5rem;
    }
    .scope-item:last-child {
      margin-bottom: 0;
    }
    .scope-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%%;
      background: #22c55e;
    }
    .btn-primary {
      width: 100%%;
      padding: 0.875rem;
      background: linear-gradient(135deg, #6366f1 0%%, #9333ea 100%%);
      border: none;
      border-radius: 12px;
      color: #fff;
      font-size: 1rem;
      font-weight: 600;
      cursor: pointer;
      box-shadow: 0 4px 14px rgba(147, 51, 234, 0.4);
      transition: transform 0.1s, box-shadow 0.2s;
    }
    .btn-primary:hover {
      transform: translateY(-1px);
      box-shadow: 0 6px 20px rgba(147, 51, 234, 0.6);
    }
    .btn-primary:active {
      transform: translateY(0);
    }
    .footer-note {
      text-align: center;
      margin-top: 1.5rem;
      font-size: 0.775rem;
      color: #64748b;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="brand">
      <div class="brand-icon">G</div>
      <div>
        <div class="brand-title">gorfc OIDC</div>
        <div class="brand-subtitle">Identity Provider</div>
      </div>
    </div>

    <h2>Sign in to continue</h2>
    <p class="desc">The application is requesting permission to access your identity claims.</p>

    <div class="client-badge">Client: %s</div>

    <form method="POST" action="/login">
      <input type="hidden" name="client_id" value="%s">
      <input type="hidden" name="redirect_uri" value="%s">
      <input type="hidden" name="response_type" value="%s">
      <input type="hidden" name="scope" value="%s">
      <input type="hidden" name="state" value="%s">

      <div class="form-group">
        <label for="email">User / Email</label>
        <input type="email" id="email" name="email" value="alice@example.com" required>
      </div>

      <div class="form-group">
        <label for="password">Password</label>
        <input type="password" id="password" name="password" value="••••••••" required>
      </div>

      <div class="scopes-list">
        <div style="font-size:0.775rem; color:#94a3b8; font-weight:600; margin-bottom:0.5rem; text-transform:uppercase; letter-spacing:0.05em;">Requested Scopes</div>
        <div class="scope-item"><div class="scope-dot"></div> OpenID Connect Authentication (openid)</div>
        <div class="scope-item"><div class="scope-dot"></div> Profile & Full Name (profile)</div>
        <div class="scope-item"><div class="scope-dot"></div> Email Address (email)</div>
      </div>

      <button type="submit" class="btn-primary">Approve & Sign In</button>
    </form>

    <div class="footer-note">Powered by gorfc • Zero Dependencies RFC Library</div>
  </div>
</body>
</html>`, authReq.ClientID, authReq.ClientID, authReq.RedirectURI, authReq.ResponseType, authReq.Scope, authReq.State)

	_, _ = w.Write([]byte(html))
}
