package portal

import (
	"context"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	coreusage "github.com/router-for-me/CLIProxyAPI/v6/sdk/cliproxy/usage"
)

// BillingPlugin implements usage.Plugin to deduct balance for portal users
// after each API request completes.
type BillingPlugin struct {
	portal *Portal

	// In-memory balance cache with short TTL for invalidation.
	cacheMu sync.RWMutex
	cache   map[string]cachedBalance
}

type cachedBalance struct {
	balance   int64
	fetchedAt time.Time
}

// NewBillingPlugin creates a billing plugin wired to the portal.
func NewBillingPlugin(p *Portal) *BillingPlugin {
	return &BillingPlugin{
		portal: p,
		cache:  make(map[string]cachedBalance),
	}
}

// HandleUsage implements coreusage.Plugin. It deducts balance for portal users.
func (bp *BillingPlugin) HandleUsage(ctx context.Context, record coreusage.Record) {
	if bp == nil || bp.portal == nil {
		return
	}

	// Extract user_id from the record. The portal access provider sets APIKey
	// to the key prefix and stores user_id in the metadata flow via gin context.
	userID := extractPortalUserID(ctx, record)
	if userID == "" {
		return // not a portal user
	}

	cost, err := bp.portal.CalculateCost(
		ctx,
		record.Model,
		record.Detail.InputTokens,
		record.Detail.OutputTokens,
		record.Detail.CachedTokens,
	)
	if err != nil {
		log.WithError(err).Errorf("portal billing: failed to calculate cost for user %s model %s", userID, record.Model)
		return
	}
	if cost <= 0 {
		return
	}

	description := fmt.Sprintf("API usage: %s (%d in, %d out tokens)",
		record.Model, record.Detail.InputTokens, record.Detail.OutputTokens)

	_, err = bp.portal.AtomicDeduct(ctx, userID, cost, description, record.AuthID)
	if err != nil {
		log.WithError(err).Warnf("portal billing: failed to deduct %d cents from user %s", cost, userID)
		return
	}

	// Invalidate cache.
	bp.invalidateCache(userID)
}

func (bp *BillingPlugin) invalidateCache(userID string) {
	bp.cacheMu.Lock()
	delete(bp.cache, userID)
	bp.cacheMu.Unlock()
}

// extractPortalUserID attempts to extract the portal user ID from the usage record context.
func extractPortalUserID(ctx context.Context, record coreusage.Record) string {
	// The portal access provider sets source="portal" in metadata.
	// We check if the record came from a portal-authenticated request by examining
	// the gin context for the portal user_id.
	if ctx == nil {
		return ""
	}

	// Try to get from gin context (the canonical source).
	type ginContextKey struct{}
	if ginCtx, ok := ctx.Value("gin").(interface {
		GetString(string) string
		Get(string) (any, bool)
	}); ok && ginCtx != nil {
		// Check access metadata.
		if meta, exists := ginCtx.Get("accessMetadata"); exists {
			if metadata, ok := meta.(map[string]string); ok {
				if metadata["source"] == "portal" {
					return metadata["user_id"]
				}
			}
		}
	}

	// Fallback: check if the record source indicates portal.
	if record.Source == "portal" && record.AuthID != "" {
		return record.AuthID
	}

	return ""
}
