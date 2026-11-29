package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"example.com/oidc-server/db"
	"example.com/oidc-server/keys"
	"example.com/oidc-server/ui"
	"github.com/davfer/gorfc/oidc"
	"github.com/davfer/gorfc/rfc6749"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	mongoURI := os.Getenv("MONGO_URI")
	if mongoURI == "" {
		mongoURI = "mongodb://localhost:27017"
	}

	issuerURI := os.Getenv("ISSUER_URI")
	if issuerURI == "" {
		issuerURI = fmt.Sprintf("http://localhost:%s", port)
	}

	fmt.Println("--------------------------------------------------")
	fmt.Println("  gorfc OpenID Connect Provider (MongoDB + HTML UI)")
	fmt.Println("--------------------------------------------------")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Connect to MongoDB
	mongoDB, err := db.ConnectMongo(ctx, mongoURI, "gorfc_oidc_db")
	if err != nil {
		log.Fatalf("Fatal: Mongo connection failed: %v", err)
	}

	// 2. Initialize Stores
	clientStore := db.NewMongoClientStore(mongoDB.Database)
	identityStore := db.NewMongoIdentityStore(mongoDB.Database)
	tokenStore := db.NewMongoTokenStore(mongoDB.Database)

	// Seed demo records into MongoDB
	if err := clientStore.SeedDemoClient(ctx, "demo-client", fmt.Sprintf("http://localhost:%s/callback", port)); err != nil {
		fmt.Printf("[Warning] Client seed: %v\n", err)
	}
	if err := identityStore.SeedDemoUser(ctx, "user-1001", "Alice Smith", "alice@example.com"); err != nil {
		fmt.Printf("[Warning] Identity seed: %v\n", err)
	}

	// 3. Initialize Key Provider & Signer
	kp, err := keys.NewKeyProvider()
	if err != nil {
		log.Fatalf("Fatal: Key generation failed: %v", err)
	}
	idTokenIssuer := kp.IDTokenIssuer(issuerURI)
	jwksKeyProvider := kp.JWKSKeyProvider()

	// 4. Build OIDC Provider using gorfc Fluent Builder
	builder := oidc.NewBuilder()
	builder.SetIssuer(issuerURI)
	builder.SetClientStore(clientStore)
	builder.SetIdentityProvider(identityStore)
	builder.SetUserInfoProvider(identityStore)
	builder.SetIDTokenIssuer(idTokenIssuer)
	builder.SetTokenValidator(tokenStore)
	builder.SetJWKSProvider(jwksKeyProvider)

	// 5. Configure HTML Login & Consent Interaction Handler
	htmlUI := ui.NewHTMLInteractionHandler()
	builder.SetHumanInteractionHandler(htmlUI)

	provider, err := builder.Build()
	if err != nil {
		log.Fatalf("Fatal: Failed to build OIDC provider: %v", err)
	}

	// 6. Create OIDC Server Mux and register /login route
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		htmlUI.HandleInteraction(w, r, rfc6749.AuthorizationRequest{})
	})
	mux.Handle("/", oidc.NewServer(provider))

	fmt.Printf("[Info] OIDC Provider Issuer: %s\n", issuerURI)
	fmt.Printf("[Info] Discovery Endpoint:  %s/.well-known/openid-configuration\n", issuerURI)
	fmt.Printf("[Info] Authorize Endpoint:  %s/authorize\n", issuerURI)
	fmt.Printf("[Info] Token Endpoint:      %s/token\n", issuerURI)
	fmt.Printf("[Info] UserInfo Endpoint:   %s/userinfo\n", issuerURI)
	fmt.Printf("[Info] JWKS Endpoint:       %s/jwks\n", issuerURI)
	fmt.Printf("[Info] Login/Consent UI:    %s/login\n", issuerURI)
	fmt.Printf("[Info] Listening on :%s\n", port)

	httpServer := &http.Server{
		Addr:    ":" + port,
		Handler: mux,
	}

	// Graceful shutdown handling
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	go func() {
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}()

	<-stop
	fmt.Println("\n[Info] Shutting down OIDC Provider...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
	fmt.Println("[Info] OIDC Provider stopped cleanly.")
}
