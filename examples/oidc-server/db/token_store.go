package db

import (
	"context"
	"fmt"
	"time"

	"github.com/davfer/gorfc/oidc/userinfo"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// MongoTokenDoc represents an Access Token document stored in MongoDB.
type MongoTokenDoc struct {
	ID        string    `bson:"_id"` // Access token string
	Subject   string    `bson:"subject"`
	ClientID  string    `bson:"client_id"`
	Scopes    []string  `bson:"scopes"`
	ExpiresAt time.Time `bson:"expires_at"`
}

// MongoTokenStore implements userinfo.TokenValidator and persists issued access tokens.
type MongoTokenStore struct {
	collection *mongo.Collection
}

var _ userinfo.TokenValidator = (*MongoTokenStore)(nil)

// NewMongoTokenStore initializes a token store backed by MongoDB `tokens` collection.
func NewMongoTokenStore(db *mongo.Database) *MongoTokenStore {
	return &MongoTokenStore{
		collection: db.Collection("tokens"),
	}
}

// ValidateAccessToken parses and validates an Access Token string against MongoDB.
func (s *MongoTokenStore) ValidateAccessToken(ctx context.Context, tokenStr string) (string, []string, error) {
	var doc MongoTokenDoc
	err := s.collection.FindOne(ctx, bson.M{"_id": tokenStr}).Decode(&doc)
	if err != nil {
		if err == mongo.ErrNoDocuments {
			// For demonstration, allow mock tokens
			if tokenStr == "demo_access_token_123" {
				return "user-1001", []string{"openid", "profile", "email"}, nil
			}
			return "", nil, fmt.Errorf("token not found")
		}
		return "", nil, fmt.Errorf("mongo token lookup failed: %w", err)
	}

	if time.Now().After(doc.ExpiresAt) {
		return "", nil, fmt.Errorf("token expired")
	}

	return doc.Subject, doc.Scopes, nil
}

// SaveToken saves a new access token into MongoDB.
func (s *MongoTokenStore) SaveToken(ctx context.Context, tokenStr string, subject string, clientID string, scopes []string, ttl time.Duration) error {
	doc := MongoTokenDoc{
		ID:        tokenStr,
		Subject:   subject,
		ClientID:  clientID,
		Scopes:    scopes,
		ExpiresAt: time.Now().Add(ttl),
	}

	_, err := s.collection.InsertOne(ctx, doc)
	return err
}
