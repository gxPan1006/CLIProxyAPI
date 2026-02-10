package api

import (
	"context"
	"database/sql"
	_ "embed"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal"
	portalaccess "github.com/router-for-me/CLIProxyAPI/v6/internal/access/portal_access"
	portalhandlers "github.com/router-for-me/CLIProxyAPI/v6/internal/portal/handlers"
	portalmiddleware "github.com/router-for-me/CLIProxyAPI/v6/internal/portal/middleware"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v6/sdk/access"
	coreusage "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/usage"
	log "github.com/sirupsen/logrus"
)

//go:embed portal.html
var portalHTMLContent string

// PortalModule holds portal-related components for the server.
type PortalModule struct {
	Portal         *portal.Portal
	AccessProvider *portalaccess.Provider
	BillingPlugin  *portal.BillingPlugin
	Handlers       *portalhandlers.PortalHandler
}

// InitPortalModule initializes the portal subsystem if enabled.
// Returns nil if portal is disabled or if initialization fails.
func InitPortalModule(ctx context.Context, db *sql.DB, cfg *config.Config, schema string) (*PortalModule, error) {
	if cfg == nil || !cfg.UserPortal.Enabled {
		return nil, nil
	}
	if db == nil {
		log.Warn("portal: enabled but no PostgreSQL connection available, disabling")
		return nil, nil
	}

	p, err := portal.New(db, &cfg.UserPortal, schema)
	if err != nil {
		return nil, err
	}

	if err := p.Bootstrap(ctx); err != nil {
		return nil, err
	}

	accessProvider := portalaccess.NewProvider(p)
	billingPlugin := portal.NewBillingPlugin(p)
	handlers := portalhandlers.NewPortalHandler(p)

	// Register billing plugin.
	coreusage.RegisterPlugin(billingPlugin)

	log.Info("portal: user portal initialized successfully")

	return &PortalModule{
		Portal:         p,
		AccessProvider: accessProvider,
		BillingPlugin:  billingPlugin,
		Handlers:       handlers,
	}, nil
}

// RegisterPortalRoutes attaches portal HTTP routes to the engine.
func RegisterPortalRoutes(engine *gin.Engine, pm *PortalModule) {
	if engine == nil || pm == nil || pm.Portal == nil {
		return
	}

	h := pm.Handlers
	p := pm.Portal

	// Set Supabase URL for JWKS fetching (needed for ES256 JWT validation)
	cfg := p.Config()
	if cfg.SupabaseURL != "" {
		portalmiddleware.SetSupabaseURL(cfg.SupabaseURL)
	}

	portalGroup := engine.Group("/v0/portal")
	{
		// Public endpoints (no JWT required).
		portalGroup.GET("/auth/config", h.GetAuthConfig)
		portalGroup.GET("/auth/google", h.GoogleLogin)
		portalGroup.GET("/auth/google/callback", h.GoogleCallback)
		portalGroup.POST("/auth/refresh", h.RefreshToken)
		portalGroup.POST("/stripe/webhook", h.StripeWebhook)
		portalGroup.GET("/pricing", h.GetPricingRules)

		// Protected endpoints (JWT required).
		protected := portalGroup.Group("")
		protected.Use(portalmiddleware.JWTAuth(p))
		{
			protected.GET("/me", h.GetMe)
			protected.POST("/auth/sync", h.SyncSupabaseUser)
			protected.GET("/dashboard", h.GetDashboard)
			protected.GET("/usage", h.GetUsage)
			protected.GET("/balance", h.GetBalance)
			protected.POST("/topup", h.CreateTopUp)
			protected.GET("/api-keys", h.ListAPIKeys)
			protected.POST("/api-keys", h.CreateAPIKey)
			protected.DELETE("/api-keys/:id", h.RevokeAPIKey)
			protected.POST("/auth/logout", h.Logout)
		}
	}

	// Serve portal HTML.
	engine.GET("/portal.html", servePortalHTML)

	log.Info("portal: routes registered at /v0/portal/*")
}

// AppendPortalAccessProvider adds the portal access provider to the manager.
func AppendPortalAccessProvider(manager *sdkaccess.Manager, pm *PortalModule) {
	if manager == nil || pm == nil || pm.AccessProvider == nil {
		return
	}

	current := manager.Providers()
	current = append(current, pm.AccessProvider)
	manager.SetProviders(current)
}

func servePortalHTML(c *gin.Context) {
	if portalHTMLContent == "" {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.String(http.StatusOK, portalHTMLContent)
}

// RegisterPortalAuthConfigOnly registers only the auth config endpoint for Supabase auth mode
// when the full portal module cannot be initialized (e.g., no database connection).
// This allows frontend to detect auth mode and use Supabase auth directly.
func RegisterPortalAuthConfigOnly(engine *gin.Engine, cfg *config.UserPortalConfig) {
	if engine == nil || cfg == nil {
		return
	}

	portalGroup := engine.Group("/v0/portal")
	{
		portalGroup.GET("/auth/config", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"auth_mode":         cfg.AuthMode,
				"supabase_url":      cfg.SupabaseURL,
				"supabase_anon_key": cfg.SupabaseAnonKey,
			})
		})
	}

	// Serve portal HTML.
	engine.GET("/portal.html", servePortalHTML)

	log.Info("portal: auth-config-only mode registered at /v0/portal/auth/config")
}

// openPortalDB opens a PostgreSQL connection for the portal module.
// Returns nil if the URL is empty or the connection fails.
func openPortalDB(databaseURL string) *sql.DB {
	dsn := strings.TrimSpace(databaseURL)
	if dsn == "" {
		return nil
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		log.Errorf("portal: failed to open database: %v", err)
		return nil
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	if err := db.Ping(); err != nil {
		log.Errorf("portal: failed to ping database: %v", err)
		db.Close()
		return nil
	}
	log.Info("portal: database connection established")
	return db
}
