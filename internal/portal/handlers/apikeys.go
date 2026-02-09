package handlers

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal"
)

// ListAPIKeys returns all API keys for the current user.
func (h *PortalHandler) ListAPIKeys(c *gin.Context) {
	userID := c.GetString("portal_user_id")
	keys, err := h.Portal.ListAPIKeys(c.Request.Context(), userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list api keys"})
		return
	}
	if keys == nil {
		keys = []portal.APIKey{}
	}
	c.JSON(http.StatusOK, gin.H{"api_keys": keys})
}

// CreateAPIKey generates a new API key for the current user.
func (h *PortalHandler) CreateAPIKey(c *gin.Context) {
	userID := c.GetString("portal_user_id")
	var req struct {
		Name string `json:"name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		req.Name = "default"
	}
	if req.Name == "" {
		req.Name = "default"
	}

	rawKey, key, err := h.Portal.GenerateAPIKey(c.Request.Context(), userID, req.Name)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create api key"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"raw_key": rawKey,
		"api_key": key,
	})
}

// RevokeAPIKey deactivates an API key.
func (h *PortalHandler) RevokeAPIKey(c *gin.Context) {
	userID := c.GetString("portal_user_id")
	keyID := c.Param("id")
	if keyID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "key id required"})
		return
	}

	err := h.Portal.RevokeAPIKey(c.Request.Context(), userID, keyID)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, gin.H{"error": "api key not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke api key"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "api key revoked"})
}
