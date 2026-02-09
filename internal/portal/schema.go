package portal

import (
	"context"
	"database/sql"
	"fmt"
)

// EnsureSchema creates the portal tables if they do not exist.
func EnsureSchema(ctx context.Context, db *sql.DB, schema string) error {
	if db == nil {
		return fmt.Errorf("portal: nil database connection")
	}

	prefix := ""
	if schema != "" {
		if _, err := db.ExecContext(ctx, fmt.Sprintf("CREATE SCHEMA IF NOT EXISTS %s", quoteIdent(schema))); err != nil {
			return fmt.Errorf("portal: create schema: %w", err)
		}
		prefix = quoteIdent(schema) + "."
	}

	stmts := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %susers (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			google_id TEXT UNIQUE,
			supabase_id TEXT UNIQUE,
			email TEXT NOT NULL,
			name TEXT NOT NULL DEFAULT '',
			avatar_url TEXT NOT NULL DEFAULT '',
			balance_cents BIGINT NOT NULL DEFAULT 0,
			is_active BOOLEAN NOT NULL DEFAULT true,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`, prefix),

		// Add supabase_id column if it doesn't exist (for migration).
		fmt.Sprintf(`DO $$ BEGIN
			ALTER TABLE %susers ADD COLUMN IF NOT EXISTS supabase_id TEXT UNIQUE;
		EXCEPTION WHEN duplicate_column THEN NULL;
		END $$`, prefix),

		// Make google_id nullable for Supabase-only users.
		fmt.Sprintf(`DO $$ BEGIN
			ALTER TABLE %susers ALTER COLUMN google_id DROP NOT NULL;
		EXCEPTION WHEN others THEN NULL;
		END $$`, prefix),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %suser_api_keys (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES %susers(id) ON DELETE CASCADE,
			key_hash TEXT UNIQUE NOT NULL,
			key_prefix TEXT NOT NULL DEFAULT '',
			name TEXT NOT NULL DEFAULT '',
			is_active BOOLEAN NOT NULL DEFAULT true,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			last_used_at TIMESTAMPTZ
		)`, prefix, prefix),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %stransactions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES %susers(id) ON DELETE CASCADE,
			type TEXT NOT NULL,
			amount_cents BIGINT NOT NULL,
			balance_after BIGINT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			reference_id TEXT NOT NULL DEFAULT '',
			metadata JSONB,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`, prefix, prefix),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %spricing_rules (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			model_pattern TEXT NOT NULL,
			input_per_mtok BIGINT NOT NULL DEFAULT 0,
			output_per_mtok BIGINT NOT NULL DEFAULT 0,
			cached_per_mtok BIGINT NOT NULL DEFAULT 0,
			priority INT NOT NULL DEFAULT 0,
			is_active BOOLEAN NOT NULL DEFAULT true,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`, prefix),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %sstripe_events (
			event_id TEXT PRIMARY KEY,
			event_type TEXT NOT NULL DEFAULT '',
			processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`, prefix),

		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %suser_sessions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES %susers(id) ON DELETE CASCADE,
			refresh_token TEXT UNIQUE NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`, prefix, prefix),

		// Indexes for common lookups.
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_user_api_keys_user_id ON %suser_api_keys(user_id)`, prefix),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_transactions_user_id ON %stransactions(user_id)`, prefix),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_transactions_created_at ON %stransactions(created_at)`, prefix),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON %suser_sessions(user_id)`, prefix),
	}

	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("portal: exec DDL: %w", err)
		}
	}
	return nil
}

func quoteIdent(s string) string {
	return `"` + s + `"`
}
