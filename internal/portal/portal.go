package portal

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/router-for-me/CLIProxyAPI/v6/internal/config"
)

// Portal is the core struct holding database and configuration references
// for the user-facing portal subsystem.
type Portal struct {
	db     *sql.DB
	cfg    *config.UserPortalConfig
	schema string
}

// New creates a Portal instance. It validates that required dependencies are present.
func New(db *sql.DB, cfg *config.UserPortalConfig, schema string) (*Portal, error) {
	if db == nil {
		return nil, fmt.Errorf("portal: nil database connection")
	}
	if cfg == nil {
		return nil, fmt.Errorf("portal: nil config")
	}
	return &Portal{db: db, cfg: cfg, schema: schema}, nil
}

// Bootstrap creates portal tables and returns the Portal ready for use.
func (p *Portal) Bootstrap(ctx context.Context) error {
	return EnsureSchema(ctx, p.db, p.schema)
}

// DB returns the underlying database connection.
func (p *Portal) DB() *sql.DB { return p.db }

// Config returns the portal configuration.
func (p *Portal) Config() *config.UserPortalConfig { return p.cfg }

// tablePrefix returns the schema-qualified table prefix.
func (p *Portal) tablePrefix() string {
	if p.schema != "" {
		return quoteIdent(p.schema) + "."
	}
	return ""
}
