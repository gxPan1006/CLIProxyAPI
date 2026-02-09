package portalaccess

import (
	"context"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v6/sdk/access"
)

const apiKeyPrefix = "sk-user-"

// Provider authenticates requests using portal user API keys.
// It implements sdkaccess.Provider directly (not via factory/config system,
// since it's database-driven).
type Provider struct {
	portal *portal.Portal
}

// NewProvider creates a new portal access provider.
func NewProvider(p *portal.Portal) *Provider {
	return &Provider{portal: p}
}

// Identifier returns the provider name.
func (p *Provider) Identifier() string { return "portal-api-key" }

// Authenticate checks if the request contains a portal user API key.
func (p *Provider) Authenticate(ctx context.Context, r *http.Request) (*sdkaccess.Result, error) {
	if p == nil || p.portal == nil {
		return nil, sdkaccess.ErrNotHandled
	}

	token := extractToken(r)
	if token == "" {
		return nil, sdkaccess.ErrNotHandled
	}

	// Only handle tokens with our prefix.
	if !strings.HasPrefix(token, apiKeyPrefix) {
		return nil, sdkaccess.ErrNotHandled
	}

	hash := portal.HashAPIKey(token)
	userID, keyPrefix, err := p.portal.LookupAPIKeyHash(ctx, hash)
	if err != nil {
		return nil, sdkaccess.ErrInvalidCredential
	}

	return &sdkaccess.Result{
		Provider:  "portal-api-key",
		Principal: keyPrefix,
		Metadata: map[string]string{
			"user_id": userID,
			"source":  "portal",
		},
	}, nil
}

func extractToken(r *http.Request) string {
	// Try Authorization header first.
	authHeader := r.Header.Get("Authorization")
	if authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "bearer") {
			return strings.TrimSpace(parts[1])
		}
		return strings.TrimSpace(authHeader)
	}

	// Try X-Api-Key header (Anthropic convention).
	if key := r.Header.Get("X-Api-Key"); key != "" {
		return strings.TrimSpace(key)
	}

	// Try query parameters.
	if r.URL != nil {
		if key := r.URL.Query().Get("key"); key != "" {
			return strings.TrimSpace(key)
		}
	}

	return ""
}
