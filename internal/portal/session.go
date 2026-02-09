package portal

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	accessTokenExpiry  = 15 * time.Minute
	refreshTokenExpiry = 30 * 24 * time.Hour // 30 days
)

// JWTClaims holds the custom claims embedded in portal access tokens.
type JWTClaims struct {
	jwt.RegisteredClaims
	UserID string `json:"user_id"`
	Email  string `json:"email"`
}

// CreateAccessToken creates a short-lived JWT access token.
func (p *Portal) CreateAccessToken(userID, email string) (string, error) {
	now := time.Now()
	claims := JWTClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(accessTokenExpiry)),
			Subject:   userID,
		},
		UserID: userID,
		Email:  email,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(p.cfg.JWTSecret))
}

// CreateRefreshToken generates a cryptographically secure refresh token,
// stores it in user_sessions, and returns the raw token string.
func (p *Portal) CreateRefreshToken(ctx context.Context, userID string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("portal: generate refresh token: %w", err)
	}
	tokenStr := hex.EncodeToString(raw)
	expiresAt := time.Now().Add(refreshTokenExpiry)

	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		INSERT INTO %suser_sessions (user_id, refresh_token, expires_at)
		VALUES ($1, $2, $3)
	`, prefix)
	_, err := p.db.ExecContext(ctx, query, userID, tokenStr, expiresAt)
	if err != nil {
		return "", fmt.Errorf("portal: store refresh token: %w", err)
	}
	return tokenStr, nil
}

// ValidateAccessToken verifies a JWT access token and returns the claims.
func (p *Portal) ValidateAccessToken(tokenStr string) (*JWTClaims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &JWTClaims{}, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return []byte(p.cfg.JWTSecret), nil
	})
	if err != nil {
		return nil, fmt.Errorf("portal: invalid token: %w", err)
	}

	claims, ok := token.Claims.(*JWTClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("portal: invalid token claims")
	}
	return claims, nil
}

// RefreshAccessToken validates a refresh token and returns a new access token.
func (p *Portal) RefreshAccessToken(ctx context.Context, refreshToken string) (string, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		SELECT s.user_id, u.email
		FROM %suser_sessions s
		JOIN %susers u ON u.id = s.user_id
		WHERE s.refresh_token = $1 AND s.expires_at > NOW() AND u.is_active = true
	`, prefix, prefix)

	var userID, email string
	err := p.db.QueryRowContext(ctx, query, refreshToken).Scan(&userID, &email)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("portal: invalid or expired refresh token")
	}
	if err != nil {
		return "", fmt.Errorf("portal: lookup refresh token: %w", err)
	}

	return p.CreateAccessToken(userID, email)
}

// RevokeRefreshToken deletes a refresh token (logout).
func (p *Portal) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`DELETE FROM %suser_sessions WHERE refresh_token = $1`, prefix)
	_, err := p.db.ExecContext(ctx, query, refreshToken)
	return err
}

// CleanupExpiredSessions removes expired sessions.
func (p *Portal) CleanupExpiredSessions(ctx context.Context) error {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`DELETE FROM %suser_sessions WHERE expires_at < NOW()`, prefix)
	_, err := p.db.ExecContext(ctx, query)
	return err
}
