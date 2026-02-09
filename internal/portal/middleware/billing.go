package middleware

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal"
)

// BalanceCheck returns middleware for the /v1/* chain that verifies
// portal users have sufficient balance before allowing requests through.
// It only activates when the request was authenticated via the portal access provider.
func BalanceCheck(p *portal.Portal) gin.HandlerFunc {
	cache := &balanceCache{
		entries: make(map[string]balanceCacheEntry),
		ttl:     30 * time.Second,
	}

	return func(c *gin.Context) {
		// Only apply to portal-authenticated requests.
		meta, exists := c.Get("accessMetadata")
		if !exists {
			c.Next()
			return
		}
		metadata, ok := meta.(map[string]string)
		if !ok || metadata["source"] != "portal" {
			c.Next()
			return
		}

		userID := metadata["user_id"]
		if userID == "" {
			c.Next()
			return
		}

		// Check balance (with cache).
		balance, err := cache.get(userID, func() (int64, error) {
			return p.GetBalance(c.Request.Context(), userID)
		})
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "failed to check balance"})
			return
		}
		if balance <= 0 {
			c.AbortWithStatusJSON(http.StatusPaymentRequired, gin.H{
				"error":   "insufficient balance",
				"balance": balance,
			})
			return
		}

		c.Next()
	}
}

type balanceCacheEntry struct {
	balance   int64
	fetchedAt time.Time
}

type balanceCache struct {
	mu      sync.RWMutex
	entries map[string]balanceCacheEntry
	ttl     time.Duration
}

func (bc *balanceCache) get(userID string, fetch func() (int64, error)) (int64, error) {
	bc.mu.RLock()
	entry, ok := bc.entries[userID]
	bc.mu.RUnlock()

	if ok && time.Since(entry.fetchedAt) < bc.ttl {
		return entry.balance, nil
	}

	balance, err := fetch()
	if err != nil {
		return 0, err
	}

	bc.mu.Lock()
	bc.entries[userID] = balanceCacheEntry{balance: balance, fetchedAt: time.Now()}
	bc.mu.Unlock()

	return balance, nil
}

// InvalidateBalanceCache can be used to invalidate a specific user's cached balance.
func (bc *balanceCache) invalidate(userID string) {
	bc.mu.Lock()
	delete(bc.entries, userID)
	bc.mu.Unlock()
}
