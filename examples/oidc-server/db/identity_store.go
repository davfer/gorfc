package db

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/davfer/gorfc/oidc/authorize"
	"github.com/davfer/gorfc/oidc/identity"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// MongoUserDoc represents a user / identity document stored in MongoDB.
type MongoUserDoc struct {
	ID                  string `bson:"_id"`
	Subject             string `bson:"subject"`
	Name                string `bson:"name,omitempty"`
	GivenName           string `bson:"given_name,omitempty"`
	FamilyName          string `bson:"family_name,omitempty"`
	PreferredUsername   string `bson:"preferred_username,omitempty"`
	Email               string `bson:"email,omitempty"`
	EmailVerified       bool   `bson:"email_verified,omitempty"`
	PhoneNumber         string `bson:"phone_number,omitempty"`
	PhoneNumberVerified bool   `bson:"phone_number_verified,omitempty"`
}

// MongoIdentityStore implements identity.IdentityProvider and identity.UserInfoProvider.
type MongoIdentityStore struct {
	collection *mongo.Collection
}

// NewMongoIdentityStore initializes an identity store backed by MongoDB `identities` collection.
func NewMongoIdentityStore(db *mongo.Database) *MongoIdentityStore {
	return &MongoIdentityStore{
		collection: db.Collection("identities"),
	}
}

// GetSession extracts or looks up the active identity session for the HTTP request.
func (s *MongoIdentityStore) GetSession(ctx context.Context, r *http.Request) (identity.Session, error) {
	sub := ""
	if cookie, err := r.Cookie("gorfc_session"); err == nil && cookie.Value != "" {
		sub = cookie.Value
	}
	if sub == "" {
		sub = r.FormValue("sub")
	}

	// If no session cookie or query sub parameter is provided, trigger human interaction UI!
	if sub == "" {
		return nil, authorize.ErrNeedsHumanInteraction
	}

	var doc MongoUserDoc
	err := s.collection.FindOne(ctx, bson.M{"_id": sub}).Decode(&doc)
	if err != nil {
		if err == mongo.ErrNoDocuments {
			return &identity.DefaultSession{
				Sub:   sub,
				AuthT: time.Now().Unix(),
			}, nil
		}
		return nil, fmt.Errorf("mongo identity lookup failed: %w", err)
	}

	return &identity.DefaultSession{
		Sub:    doc.Subject,
		AuthT:  time.Now().Unix(),
		ACRVal: "pwd",
		AMRVal: []string{"password"},
		UserClaims: &identity.StandardClaims{
			Subject:           doc.Subject,
			Name:              doc.Name,
			GivenName:         doc.GivenName,
			FamilyName:        doc.FamilyName,
			PreferredUsername: doc.PreferredUsername,
			Email:             doc.Email,
			EmailVerified:     doc.EmailVerified,
			PhoneNumber:       doc.PhoneNumber,
		},
	}, nil
}

// GetUserInfo fetches UserInfo claims for a subject from MongoDB.
func (s *MongoIdentityStore) GetUserInfo(ctx context.Context, subject string, scopes []string) (*identity.StandardClaims, error) {
	var doc MongoUserDoc
	err := s.collection.FindOne(ctx, bson.M{"subject": subject}).Decode(&doc)
	if err != nil {
		if err == mongo.ErrNoDocuments {
			return &identity.StandardClaims{Subject: subject}, nil
		}
		return nil, fmt.Errorf("mongo userinfo lookup failed: %w", err)
	}

	return &identity.StandardClaims{
		Subject:           doc.Subject,
		Name:              doc.Name,
		GivenName:         doc.GivenName,
		FamilyName:        doc.FamilyName,
		PreferredUsername: doc.PreferredUsername,
		Email:             doc.Email,
		EmailVerified:     doc.EmailVerified,
		PhoneNumber:       doc.PhoneNumber,
	}, nil
}

// SeedDemoUser inserts a default demo user identity into MongoDB if not present.
func (s *MongoIdentityStore) SeedDemoUser(ctx context.Context, subject string, name string, email string) error {
	doc := MongoUserDoc{
		ID:                subject,
		Subject:           subject,
		Name:              name,
		GivenName:         "Alice",
		FamilyName:        "Smith",
		PreferredUsername: "alice",
		Email:             email,
		EmailVerified:     true,
		PhoneNumber:       "+15551234567",
	}

	_, err := s.collection.UpdateOne(
		ctx,
		bson.M{"_id": subject},
		bson.M{"$setOnInsert": doc},
		nil,
	)
	return err
}
