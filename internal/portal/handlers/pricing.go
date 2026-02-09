package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// GetPricingRules returns all pricing rules (public endpoint).
func (h *PortalHandler) GetPricingRules(c *gin.Context) {
	rules, err := h.Portal.ListPricingRules(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list pricing rules"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"pricing_rules": rules})
}
