package portal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"
)

// APIKey represents a user-generated API key.
type APIKey struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	KeyPrefix  string     `json:"key_prefix"`
	Name       string     `json:"name"`
	IsActive   bool       `json:"is_active"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

const apiKeyPrefix = "sk-user-"

// GenerateAPIKey creates a new API key, stores its hash, and returns the full key.
// The raw key is only returned once; only the hash is persisted.
func (p *Portal) GenerateAPIKey(ctx context.Context, userID, name string) (rawKey string, key *APIKey, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("portal: generate api key: %w", err)
	}
	rawKey = apiKeyPrefix + hex.EncodeToString(raw)
	keyPrefixStr := rawKey[:len(apiKeyPrefix)+8] // e.g. "sk-user-a1b2c3d4"
	keyHash := HashAPIKey(rawKey)

	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		INSERT INTO %suser_api_keys (user_id, key_hash, key_prefix, name)
		VALUES ($1, $2, $3, $4)
		RETURNING id, user_id, key_prefix, name, is_active, created_at, last_used_at
	`, prefix)

	var k APIKey
	err = p.db.QueryRowContext(ctx, query, userID, keyHash, keyPrefixStr, name).Scan(
		&k.ID, &k.UserID, &k.KeyPrefix, &k.Name, &k.IsActive, &k.CreatedAt, &k.LastUsedAt,
	)
	if err != nil {
		return "", nil, fmt.Errorf("portal: insert api key: %w", err)
	}
	return rawKey, &k, nil
}

// ListAPIKeys returns all API keys belonging to a user.
func (p *Portal) ListAPIKeys(ctx context.Context, userID string) ([]APIKey, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		SELECT id, user_id, key_prefix, name, is_active, created_at, last_used_at
		FROM %suser_api_keys WHERE user_id = $1 ORDER BY created_at DESC
	`, prefix)

	rows, err := p.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("portal: list api keys: %w", err)
	}
	defer rows.Close()

	var keys []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.KeyPrefix, &k.Name, &k.IsActive, &k.CreatedAt, &k.LastUsedAt); err != nil {
			return nil, fmt.Errorf("portal: scan api key: %w", err)
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// RevokeAPIKey deactivates an API key by ID, scoped to a user.
func (p *Portal) RevokeAPIKey(ctx context.Context, userID, keyID string) error {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`UPDATE %suser_api_keys SET is_active = false WHERE id = $1 AND user_id = $2`, prefix)
	result, err := p.db.ExecContext(ctx, query, keyID, userID)
	if err != nil {
		return fmt.Errorf("portal: revoke api key: %w", err)
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// LookupAPIKeyHash looks up a user by the SHA-256 hash of their API key.
// Returns userID and keyPrefix.
func (p *Portal) LookupAPIKeyHash(ctx context.Context, keyHash string) (string, string, error) {
	return p.GetByAPIKeyHash(ctx, keyHash)
}

// HashAPIKey computes the SHA-256 hex digest of a raw API key.
func HashAPIKey(rawKey string) string {
	h := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(h[:])
}
