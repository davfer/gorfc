package db

import (
	"context"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// MongoDatabase wraps the Mongo database connection and collections.
type MongoDatabase struct {
	Client   *mongo.Client
	Database *mongo.Database
}

// ConnectMongo initializes connection to MongoDB using the provided URI.
func ConnectMongo(ctx context.Context, uri string, dbName string) (*MongoDatabase, error) {
	if uri == "" {
		uri = "mongodb://localhost:27017"
	}
	if dbName == "" {
		dbName = "gorfc_oidc_db"
	}

	clientOpts := options.Client().ApplyURI(uri).SetTimeout(5 * time.Second)
	client, err := mongo.Connect(clientOpts)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to mongodb: %w", err)
	}

	// Ping database to verify connection
	if err := client.Ping(ctx, nil); err != nil {
		// Log warning but return client (in case mongo is starting up)
		fmt.Printf("[Warning] MongoDB ping failed at %s: %v\n", uri, err)
	} else {
		fmt.Printf("[Info] Connected to MongoDB at %s (db: %s)\n", uri, dbName)
	}

	db := client.Database(dbName)
	return &MongoDatabase{
		Client:   client,
		Database: db,
	}, nil
}
