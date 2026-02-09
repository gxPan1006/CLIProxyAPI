package portal

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Transaction represents a balance change event.
type Transaction struct {
	ID           string          `json:"id"`
	UserID       string          `json:"user_id"`
	Type         string          `json:"type"`
	AmountCents  int64           `json:"amount_cents"`
	BalanceAfter int64           `json:"balance_after"`
	Description  string          `json:"description"`
	ReferenceID  string          `json:"reference_id"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

// TransactionFilter controls pagination and date filtering for transaction queries.
type TransactionFilter struct {
	Limit  int
	Offset int
	Since  *time.Time
	Until  *time.Time
}

// ListTransactions returns transactions for a user with optional filtering.
func (p *Portal) ListTransactions(ctx context.Context, userID string, filter TransactionFilter) ([]Transaction, int64, error) {
	prefix := p.tablePrefix()

	// Count total matching records.
	countQ := fmt.Sprintf(`SELECT COUNT(*) FROM %stransactions WHERE user_id = $1`, prefix)
	args := []any{userID}
	argIdx := 2
	dateClause := ""
	if filter.Since != nil {
		dateClause += fmt.Sprintf(` AND created_at >= $%d`, argIdx)
		args = append(args, *filter.Since)
		argIdx++
	}
	if filter.Until != nil {
		dateClause += fmt.Sprintf(` AND created_at <= $%d`, argIdx)
		args = append(args, *filter.Until)
		argIdx++
	}

	var total int64
	err := p.db.QueryRowContext(ctx, countQ+dateClause, args...).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("portal: count transactions: %w", err)
	}

	// Fetch paginated results.
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	dataQ := fmt.Sprintf(`
		SELECT id, user_id, type, amount_cents, balance_after, description, reference_id, metadata, created_at
		FROM %stransactions WHERE user_id = $1 %s
		ORDER BY created_at DESC
		LIMIT %d OFFSET %d
	`, prefix, dateClause, limit, filter.Offset)

	rows, err := p.db.QueryContext(ctx, dataQ, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("portal: list transactions: %w", err)
	}
	defer rows.Close()

	var txns []Transaction
	for rows.Next() {
		var t Transaction
		if err := rows.Scan(&t.ID, &t.UserID, &t.Type, &t.AmountCents, &t.BalanceAfter,
			&t.Description, &t.ReferenceID, &t.Metadata, &t.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("portal: scan transaction: %w", err)
		}
		txns = append(txns, t)
	}
	return txns, total, rows.Err()
}
