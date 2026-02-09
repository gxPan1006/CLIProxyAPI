package middleware

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal"
)

// JWTAuth returns middleware that validates portal JWT access tokens.
// Supports both custom JWT (auth-mode: custom) and Supabase JWT (auth-mode: supabase).
// On success it sets "portal_user_id" and "portal_email" in the gin context.
func JWTAuth(p *portal.Portal) gin.HandlerFunc {
	return func(c *gin.Context) {
		authHeader := c.GetHeader("Authorization")
		if authHeader == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing authorization header"})
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid authorization format"})
			return
		}

		tokenStr := strings.TrimSpace(parts[1])
		cfg := p.Config()

		// Check auth mode
		authMode := strings.ToLower(cfg.AuthMode)
		if authMode == "" {
			authMode = "supabase" // default to supabase
		}

		var userID, email string
		var err error

		if authMode == "supabase" {
			userID, email, err = validateSupabaseJWT(tokenStr, cfg.JWTSecret)
		} else {
			// Custom JWT validation
			claims, customErr := p.ValidateAccessToken(tokenStr)
			if customErr != nil {
				err = customErr
			} else {
				userID = claims.UserID
				email = claims.Email
			}
		}

		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			return
		}

		c.Set("portal_user_id", userID)
		c.Set("portal_email", email)
		c.Next()
	}
}

// SupabaseClaims represents the JWT claims from Supabase auth.
type SupabaseClaims struct {
	jwt.RegisteredClaims
	Email         string                 `json:"email"`
	Phone         string                 `json:"phone"`
	AppMetadata   map[string]interface{} `json:"app_metadata"`
	UserMetadata  map[string]interface{} `json:"user_metadata"`
	Role          string                 `json:"role"`
	AAL           string                 `json:"aal"`
	AMR           []map[string]string    `json:"amr"`
	SessionID     string                 `json:"session_id"`
	IsAnonymous   bool                   `json:"is_anonymous"`
}

// validateSupabaseJWT validates a Supabase JWT token.
// Supabase JWTs are signed with the JWT secret from the project settings.
func validateSupabaseJWT(tokenStr string, jwtSecret string) (userID, email string, err error) {
	// Supabase uses HS256 with the JWT secret
	token, err := jwt.ParseWithClaims(tokenStr, &SupabaseClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Validate signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, jwt.ErrSignatureInvalid
		}
		return []byte(jwtSecret), nil
	})

	if err != nil {
		return "", "", err
	}

	claims, ok := token.Claims.(*SupabaseClaims)
	if !ok || !token.Valid {
		return "", "", jwt.ErrSignatureInvalid
	}

	// Subject is the user ID in Supabase
	userID = claims.Subject
	email = claims.Email

	return userID, email, nil
}

// ExtractSupabaseUserInfo extracts user info from Supabase user_metadata.
func ExtractSupabaseUserInfo(userMetadata map[string]interface{}) (name, avatarURL string) {
	if userMetadata == nil {
		return "", ""
	}

	if n, ok := userMetadata["full_name"].(string); ok {
		name = n
	} else if n, ok := userMetadata["name"].(string); ok {
		name = n
	}

	if a, ok := userMetadata["avatar_url"].(string); ok {
		avatarURL = a
	} else if a, ok := userMetadata["picture"].(string); ok {
		avatarURL = a
	}

	return name, avatarURL
}

// ParseSupabaseUserMetadata parses the user metadata from JWT into a map.
func ParseSupabaseUserMetadata(tokenStr string) (map[string]interface{}, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil, jwt.ErrTokenMalformed
	}

	// Decode payload (second part)
	payload, err := jwt.NewParser().DecodeSegment(parts[1])
	if err != nil {
		return nil, err
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}

	if meta, ok := claims["user_metadata"].(map[string]interface{}); ok {
		return meta, nil
	}

	return nil, nil
}
