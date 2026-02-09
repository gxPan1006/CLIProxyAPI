package portal

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// User represents a portal user.
type User struct {
	ID           string    `json:"id"`
	GoogleID     string    `json:"google_id"`
	SupabaseID   string    `json:"supabase_id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	AvatarURL    string    `json:"avatar_url"`
	BalanceCents int64     `json:"balance_cents"`
	IsActive     bool      `json:"is_active"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// UpsertByGoogleID creates or updates a user by Google ID, returning the user record.
func (p *Portal) UpsertByGoogleID(ctx context.Context, googleID, email, name, avatarURL string) (*User, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		INSERT INTO %susers (google_id, email, name, avatar_url)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (google_id) DO UPDATE SET
			email = EXCLUDED.email,
			name = EXCLUDED.name,
			avatar_url = EXCLUDED.avatar_url,
			updated_at = NOW()
		RETURNING id, google_id, COALESCE(supabase_id, ''), email, name, avatar_url, balance_cents, is_active, created_at, updated_at
	`, prefix)

	var u User
	err := p.db.QueryRowContext(ctx, query, googleID, email, name, avatarURL).Scan(
		&u.ID, &u.GoogleID, &u.SupabaseID, &u.Email, &u.Name, &u.AvatarURL,
		&u.BalanceCents, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("portal: upsert user: %w", err)
	}
	return &u, nil
}

// UpsertBySupabaseID creates or updates a user by Supabase user ID.
func (p *Portal) UpsertBySupabaseID(ctx context.Context, supabaseID, email, name, avatarURL string) (*User, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		INSERT INTO %susers (supabase_id, email, name, avatar_url)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (supabase_id) DO UPDATE SET
			email = EXCLUDED.email,
			name = EXCLUDED.name,
			avatar_url = EXCLUDED.avatar_url,
			updated_at = NOW()
		RETURNING id, COALESCE(google_id, ''), supabase_id, email, name, avatar_url, balance_cents, is_active, created_at, updated_at
	`, prefix)

	var u User
	err := p.db.QueryRowContext(ctx, query, supabaseID, email, name, avatarURL).Scan(
		&u.ID, &u.GoogleID, &u.SupabaseID, &u.Email, &u.Name, &u.AvatarURL,
		&u.BalanceCents, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("portal: upsert user by supabase id: %w", err)
	}
	return &u, nil
}

// GetByID retrieves a user by primary key.
func (p *Portal) GetByID(ctx context.Context, userID string) (*User, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`SELECT id, COALESCE(google_id, ''), COALESCE(supabase_id, ''), email, name, avatar_url, balance_cents, is_active, created_at, updated_at
		FROM %susers WHERE id = $1`, prefix)

	var u User
	err := p.db.QueryRowContext(ctx, query, userID).Scan(
		&u.ID, &u.GoogleID, &u.SupabaseID, &u.Email, &u.Name, &u.AvatarURL,
		&u.BalanceCents, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("portal: get user by id: %w", err)
	}
	return &u, nil
}

// GetBySupabaseID retrieves a user by Supabase user ID.
func (p *Portal) GetBySupabaseID(ctx context.Context, supabaseID string) (*User, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`SELECT id, COALESCE(google_id, ''), supabase_id, email, name, avatar_url, balance_cents, is_active, created_at, updated_at
		FROM %susers WHERE supabase_id = $1`, prefix)

	var u User
	err := p.db.QueryRowContext(ctx, query, supabaseID).Scan(
		&u.ID, &u.GoogleID, &u.SupabaseID, &u.Email, &u.Name, &u.AvatarURL,
		&u.BalanceCents, &u.IsActive, &u.CreatedAt, &u.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("portal: get user by supabase id: %w", err)
	}
	return &u, nil
}

// GetByAPIKeyHash retrieves the user ID and key prefix for an API key hash.
func (p *Portal) GetByAPIKeyHash(ctx context.Context, keyHash string) (userID, keyPrefix string, err error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		SELECT k.user_id, k.key_prefix
		FROM %suser_api_keys k
		JOIN %susers u ON u.id = k.user_id
		WHERE k.key_hash = $1 AND k.is_active = true AND u.is_active = true
	`, prefix, prefix)

	err = p.db.QueryRowContext(ctx, query, keyHash).Scan(&userID, &keyPrefix)
	if err == sql.ErrNoRows {
		return "", "", fmt.Errorf("portal: api key not found")
	}
	if err != nil {
		return "", "", fmt.Errorf("portal: lookup api key: %w", err)
	}

	// Update last_used_at asynchronously (best-effort).
	go func() {
		updateQ := fmt.Sprintf(`UPDATE %suser_api_keys SET last_used_at = NOW() WHERE key_hash = $1`, prefix)
		_, _ = p.db.ExecContext(context.Background(), updateQ, keyHash)
	}()

	return userID, keyPrefix, nil
}
