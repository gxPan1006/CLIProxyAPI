package middleware

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/router-for-me/CLIProxyAPI/v6/internal/portal"
	log "github.com/sirupsen/logrus"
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
			log.Debugf("portal JWT validation failed (mode=%s, supabaseURL=%s): %v", authMode, supabaseURLForJWKS, err)
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			return
		}

		// For Supabase auth, resolve the Supabase UUID to the portal internal ID.
		// The JWT subject is the Supabase user UUID, but all portal DB queries use
		// the internal portal UUID. We always store the original Supabase ID separately.
		if authMode == "supabase" && userID != "" {
			c.Set("portal_supabase_id", userID)
			if cached, ok := supabaseIDMap.Load(userID); ok {
				userID = cached.(string)
			} else if u, lookupErr := p.GetBySupabaseID(c.Request.Context(), userID); lookupErr == nil && u != nil {
				supabaseIDMap.Store(userID, u.ID)
				userID = u.ID
			}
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
	AMR           []map[string]interface{} `json:"amr"`
	SessionID     string                 `json:"session_id"`
	IsAnonymous   bool                   `json:"is_anonymous"`
}

// JWKS cache for Supabase public keys
var (
	jwksCache     *JWKSet
	jwksCacheMu   sync.RWMutex
	jwksCacheTime time.Time
	jwksCacheTTL  = 1 * time.Hour
)

// supabaseIDMap caches Supabase UUID → portal internal UUID to avoid
// a DB lookup on every authenticated request.
var supabaseIDMap sync.Map

// JWKSet represents a JSON Web Key Set
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// JWK represents a JSON Web Key
type JWK struct {
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// getSupabaseJWKS fetches and caches the JWKS from Supabase
func getSupabaseJWKS(supabaseURL string) (*JWKSet, error) {
	jwksCacheMu.RLock()
	if jwksCache != nil && time.Since(jwksCacheTime) < jwksCacheTTL {
		defer jwksCacheMu.RUnlock()
		return jwksCache, nil
	}
	jwksCacheMu.RUnlock()

	jwksCacheMu.Lock()
	defer jwksCacheMu.Unlock()

	// Double-check after acquiring write lock
	if jwksCache != nil && time.Since(jwksCacheTime) < jwksCacheTTL {
		return jwksCache, nil
	}

	// Fetch JWKS from Supabase
	jwksURL := strings.TrimSuffix(supabaseURL, "/") + "/auth/v1/.well-known/jwks.json"
	resp, err := http.Get(jwksURL)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read JWKS response: %w", err)
	}

	var jwks JWKSet
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("failed to parse JWKS: %w", err)
	}

	jwksCache = &jwks
	jwksCacheTime = time.Now()
	return jwksCache, nil
}

// jwkToECDSAPublicKey converts a JWK to an ECDSA public key
func jwkToECDSAPublicKey(jwk JWK) (*ecdsa.PublicKey, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported key type: %s/%s", jwk.Kty, jwk.Crv)
	}

	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil {
		return nil, fmt.Errorf("failed to decode X: %w", err)
	}

	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Y: %w", err)
	}

	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}

// supabaseURL is set when validating - used to fetch JWKS
var supabaseURLForJWKS string

// SetSupabaseURL sets the Supabase URL for JWKS fetching
func SetSupabaseURL(url string) {
	supabaseURLForJWKS = url
}

// CacheSupabaseIDMapping stores a Supabase UUID → portal internal UUID mapping.
func CacheSupabaseIDMapping(supabaseID, portalID string) {
	supabaseIDMap.Store(supabaseID, portalID)
}

// validateSupabaseJWT validates a Supabase JWT token.
// Supports both ES256 (new) and HS256 (legacy) signing methods.
func validateSupabaseJWT(tokenStr string, jwtSecret string) (userID, email string, err error) {
	token, err := jwt.ParseWithClaims(tokenStr, &SupabaseClaims{}, func(token *jwt.Token) (interface{}, error) {
		// Check signing method
		switch token.Method.(type) {
		case *jwt.SigningMethodECDSA:
			// ES256 - use JWKS public key
			if supabaseURLForJWKS == "" {
				return nil, fmt.Errorf("supabase URL not configured for JWKS")
			}

			jwks, err := getSupabaseJWKS(supabaseURLForJWKS)
			if err != nil {
				return nil, err
			}

			kid, _ := token.Header["kid"].(string)
			for _, jwk := range jwks.Keys {
				if jwk.Kid == kid || kid == "" {
					return jwkToECDSAPublicKey(jwk)
				}
			}
			return nil, fmt.Errorf("no matching key found in JWKS")

		case *jwt.SigningMethodHMAC:
			// HS256 - use shared secret (legacy)
			return []byte(jwtSecret), nil

		default:
			return nil, jwt.ErrSignatureInvalid
		}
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
