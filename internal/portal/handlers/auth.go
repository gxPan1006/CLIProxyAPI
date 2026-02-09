package handlers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal/middleware"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// PortalHandler holds references needed by portal HTTP handlers.
type PortalHandler struct {
	Portal      *portal.Portal
	OAuthConfig *oauth2.Config
}

// NewPortalHandler constructs a handler set for the user portal.
func NewPortalHandler(p *portal.Portal) *PortalHandler {
	cfg := p.Config()
	oauthCfg := &oauth2.Config{
		ClientID:     cfg.GoogleClientID,
		ClientSecret: cfg.GoogleClientSecret,
		RedirectURL:  cfg.GoogleRedirectURL,
		Scopes:       []string{"openid", "email", "profile"},
		Endpoint:     google.Endpoint,
	}
	return &PortalHandler{Portal: p, OAuthConfig: oauthCfg}
}

// GetAuthConfig returns the auth configuration for the frontend.
// GET /v0/portal/auth/config
func (h *PortalHandler) GetAuthConfig(c *gin.Context) {
	cfg := h.Portal.Config()
	authMode := strings.ToLower(cfg.AuthMode)
	if authMode == "" {
		authMode = "supabase"
	}

	response := gin.H{
		"auth_mode": authMode,
	}

	if authMode == "supabase" {
		response["supabase_url"] = cfg.SupabaseURL
		response["supabase_anon_key"] = cfg.SupabaseAnonKey
	}

	c.JSON(http.StatusOK, response)
}

// SyncSupabaseUser handles POST /v0/portal/auth/sync.
// Called by frontend after Supabase login to sync user to our database.
func (h *PortalHandler) SyncSupabaseUser(c *gin.Context) {
	// Get user info from JWT (already validated by middleware)
	userID, _ := c.Get("portal_user_id")
	email, _ := c.Get("portal_email")

	userIDStr, _ := userID.(string)
	emailStr, _ := email.(string)

	if userIDStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user"})
		return
	}

	// Extract additional info from the Authorization header
	authHeader := c.GetHeader("Authorization")
	var name, avatarURL string
	if parts := strings.SplitN(authHeader, " ", 2); len(parts) == 2 {
		if userMeta, err := middleware.ParseSupabaseUserMetadata(parts[1]); err == nil && userMeta != nil {
			name, avatarURL = middleware.ExtractSupabaseUserInfo(userMeta)
		}
	}

	// If name is empty, use email prefix
	if name == "" && emailStr != "" {
		if idx := strings.Index(emailStr, "@"); idx > 0 {
			name = emailStr[:idx]
		}
	}

	// Upsert user (using Supabase user ID as the identifier)
	user, err := h.Portal.UpsertBySupabaseID(c.Request.Context(), userIDStr, emailStr, name, avatarURL)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to sync user"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"user": user,
	})
}

// GoogleLogin redirects to Google OAuth consent screen (custom auth mode only).
func (h *PortalHandler) GoogleLogin(c *gin.Context) {
	cfg := h.Portal.Config()
	authMode := strings.ToLower(cfg.AuthMode)
	if authMode == "" {
		authMode = "supabase"
	}

	if authMode == "supabase" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":    "custom OAuth disabled",
			"auth_mode": "supabase",
			"message":  "Use Supabase client-side auth instead",
		})
		return
	}

	state := generateState()
	url := h.OAuthConfig.AuthCodeURL(state, oauth2.AccessTypeOffline)
	c.Redirect(http.StatusTemporaryRedirect, url)
}

// GoogleCallback handles the OAuth callback from Google (custom auth mode only).
func (h *PortalHandler) GoogleCallback(c *gin.Context) {
	cfg := h.Portal.Config()
	authMode := strings.ToLower(cfg.AuthMode)
	if authMode == "" {
		authMode = "supabase"
	}

	if authMode == "supabase" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "custom OAuth disabled"})
		return
	}

	code := c.Query("code")
	if code == "" {
		errMsg := c.Query("error")
		if errMsg == "" {
			errMsg = "missing authorization code"
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": errMsg})
		return
	}

	token, err := h.OAuthConfig.Exchange(context.Background(), code)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to exchange code: " + err.Error()})
		return
	}

	// Fetch user info from Google.
	client := h.OAuthConfig.Client(context.Background(), token)
	resp, err := client.Get("https://www.googleapis.com/oauth2/v2/userinfo")
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to get user info"})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var userInfo struct {
		ID      string `json:"id"`
		Email   string `json:"email"`
		Name    string `json:"name"`
		Picture string `json:"picture"`
	}
	if err := json.Unmarshal(body, &userInfo); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to parse user info"})
		return
	}

	// Upsert user.
	user, err := h.Portal.UpsertByGoogleID(c.Request.Context(), userInfo.ID, userInfo.Email, userInfo.Name, userInfo.Picture)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create user"})
		return
	}

	// Create tokens.
	accessToken, err := h.Portal.CreateAccessToken(user.ID, user.Email)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create access token"})
		return
	}
	refreshToken, err := h.Portal.CreateRefreshToken(c.Request.Context(), user.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create refresh token"})
		return
	}

	// Redirect to portal frontend with tokens.
	portalBase := strings.TrimRight(h.Portal.Config().PortalBaseURL, "/")
	if portalBase == "" {
		// Fallback: return JSON directly.
		c.JSON(http.StatusOK, gin.H{
			"access_token":  accessToken,
			"refresh_token": refreshToken,
			"user":          user,
		})
		return
	}

	redirectURL := fmt.Sprintf("%s/#/auth/callback?access_token=%s&refresh_token=%s",
		portalBase, accessToken, refreshToken)
	c.Redirect(http.StatusTemporaryRedirect, redirectURL)
}

// RefreshToken handles POST /v0/portal/auth/refresh (custom auth mode only).
func (h *PortalHandler) RefreshToken(c *gin.Context) {
	cfg := h.Portal.Config()
	authMode := strings.ToLower(cfg.AuthMode)
	if authMode == "" {
		authMode = "supabase"
	}

	if authMode == "supabase" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":   "use Supabase client-side token refresh",
			"auth_mode": "supabase",
		})
		return
	}

	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.RefreshToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "refresh_token required"})
		return
	}

	accessToken, err := h.Portal.RefreshAccessToken(c.Request.Context(), req.RefreshToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired refresh token"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"access_token": accessToken})
}

// Logout handles POST /v0/portal/auth/logout.
func (h *PortalHandler) Logout(c *gin.Context) {
	cfg := h.Portal.Config()
	authMode := strings.ToLower(cfg.AuthMode)
	if authMode == "" {
		authMode = "supabase"
	}

	if authMode == "supabase" {
		// For Supabase, logout is handled client-side
		c.JSON(http.StatusOK, gin.H{"message": "logged out"})
		return
	}

	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.RefreshToken == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "refresh_token required"})
		return
	}

	_ = h.Portal.RevokeRefreshToken(c.Request.Context(), req.RefreshToken)
	c.JSON(http.StatusOK, gin.H{"message": "logged out"})
}

func generateState() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
