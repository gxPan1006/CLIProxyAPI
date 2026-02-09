package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal"
)

// GetMe returns the current user profile.
func (h *PortalHandler) GetMe(c *gin.Context) {
	userID := c.GetString("portal_user_id")
	user, err := h.Portal.GetByID(c.Request.Context(), userID)
	if err != nil || user == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	c.JSON(http.StatusOK, user)
}

// GetDashboard returns a combined dashboard view: balance + recent transactions + stats.
func (h *PortalHandler) GetDashboard(c *gin.Context) {
	userID := c.GetString("portal_user_id")
	ctx := c.Request.Context()

	user, err := h.Portal.GetByID(ctx, userID)
	if err != nil || user == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}

	txns, _, err := h.Portal.ListTransactions(ctx, userID, portal.TransactionFilter{Limit: 10})
	if err != nil {
		txns = nil
	}

	c.JSON(http.StatusOK, gin.H{
		"user":                user,
		"recent_transactions": txns,
	})
}

// GetBalance returns the current user balance.
func (h *PortalHandler) GetBalance(c *gin.Context) {
	userID := c.GetString("portal_user_id")
	balance, err := h.Portal.GetBalance(c.Request.Context(), userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to get balance"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"balance_cents": balance})
}

// GetUsage returns transaction history with pagination.
func (h *PortalHandler) GetUsage(c *gin.Context) {
	userID := c.GetString("portal_user_id")

	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.DefaultQuery("offset", "0"))

	filter := portal.TransactionFilter{Limit: limit, Offset: offset}

	if sinceStr := c.Query("since"); sinceStr != "" {
		if t, err := time.Parse(time.RFC3339, sinceStr); err == nil {
			filter.Since = &t
		}
	}
	if untilStr := c.Query("until"); untilStr != "" {
		if t, err := time.Parse(time.RFC3339, untilStr); err == nil {
			filter.Until = &t
		}
	}

	txns, total, err := h.Portal.ListTransactions(c.Request.Context(), userID, filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list transactions"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"transactions": txns,
		"total":        total,
		"limit":        limit,
		"offset":       offset,
	})
}
