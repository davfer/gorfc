package db

import (
	"context"

	"github.com/davfer/gorfc/oauth/client"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// MongoClientDoc represents a MongoDB document storing registered OAuth/OIDC client applications.
type MongoClientDoc struct {
	ID                   string   `bson:"_id"`
	Secret               string   `bson:"client_secret,omitempty"`
	AllowedRedirectURIs  []string `bson:"redirect_uris"`
	AllowedGrantTypes    []string `bson:"allowed_grant_types"`
	AllowedResponseTypes []string `bson:"allowed_response_types"`
	AllowedScopes        []string `bson:"allowed_scopes"`
	IsConfidential       bool     `bson:"is_confidential"`
	RequirePKCE          bool     `bson:"require_pkce"`
}

// MongoClientStore implements oauth/authorize.ClientStore and oauth/token.ClientStore.
type MongoClientStore struct {
	collection *mongo.Collection
}

// NewMongoClientStore initializes a client store backed by MongoDB `clients` collection.
func NewMongoClientStore(db *mongo.Database) *MongoClientStore {
	var coll *mongo.Collection
	if db != nil {
		coll = db.Collection("clients")
	}
	return &MongoClientStore{
		collection: coll,
	}
}

// GetClient fetches a client application by ID from MongoDB with demo fallback.
func (s *MongoClientStore) GetClient(ctx context.Context, id string) (client.Client, error) {
	if s.collection != nil {
		var doc MongoClientDoc
		err := s.collection.FindOne(ctx, bson.M{"_id": id}).Decode(&doc)
		if err == nil {
			return &client.DefaultClient{
				ID:                   doc.ID,
				Secret:               doc.Secret,
				AllowedRedirectURIs:  doc.AllowedRedirectURIs,
				AllowedGrantTypes:    doc.AllowedGrantTypes,
				AllowedResponseTypes: doc.AllowedResponseTypes,
				AllowedScopes:        doc.AllowedScopes,
				Confidential:         doc.IsConfidential,
				RequirePKCE:          doc.RequirePKCE,
			}, nil
		}
	}

	// Demo fallback for "demo-client" so example works out of the box with or without Mongo
	if id == "demo-client" {
		return &client.DefaultClient{
			ID:                   "demo-client",
			Secret:               "demo-client-secret-123",
			AllowedRedirectURIs:  []string{"http://localhost:8080/callback", "http://localhost:3000/callback"},
			AllowedGrantTypes:    []string{"authorization_code", "refresh_token", "client_credentials"},
			AllowedResponseTypes: []string{"code"},
			AllowedScopes:        []string{"openid", "profile", "email", "phone"},
			Confidential:         true,
			RequirePKCE:          false,
		}, nil
	}

	return nil, nil
}

// SeedDemoClient inserts a default demo client application into MongoDB if it does not exist.
func (s *MongoClientStore) SeedDemoClient(ctx context.Context, clientID string, redirectURI string) error {
	if s.collection == nil {
		return nil
	}

	doc := MongoClientDoc{
		ID:                   clientID,
		Secret:               "demo-client-secret-123",
		AllowedRedirectURIs:  []string{redirectURI, "http://localhost:8080/callback", "http://localhost:3000/callback"},
		AllowedGrantTypes:    []string{"authorization_code", "refresh_token", "client_credentials"},
		AllowedResponseTypes: []string{"code"},
		AllowedScopes:        []string{"openid", "profile", "email", "phone"},
		IsConfidential:       true,
		RequirePKCE:          false,
	}

	_, err := s.collection.UpdateOne(
		ctx,
		bson.M{"_id": clientID},
		bson.M{"$setOnInsert": doc},
		nil,
	)
	return err
}
