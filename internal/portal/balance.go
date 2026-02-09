package portal

import (
	"context"
	"database/sql"
	"fmt"
)

// GetBalance returns the current balance in cents for a user.
func (p *Portal) GetBalance(ctx context.Context, userID string) (int64, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`SELECT balance_cents FROM %susers WHERE id = $1`, prefix)
	var balance int64
	err := p.db.QueryRowContext(ctx, query, userID).Scan(&balance)
	if err == sql.ErrNoRows {
		return 0, fmt.Errorf("portal: user not found")
	}
	if err != nil {
		return 0, fmt.Errorf("portal: get balance: %w", err)
	}
	return balance, nil
}

// AtomicDeduct atomically deducts cost from user balance only if sufficient funds exist.
// Returns the new balance after deduction. Fails if balance < cost.
func (p *Portal) AtomicDeduct(ctx context.Context, userID string, costCents int64, description, referenceID string) (newBalance int64, err error) {
	if costCents <= 0 {
		return 0, fmt.Errorf("portal: deduct amount must be positive")
	}

	prefix := p.tablePrefix()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("portal: begin tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	// Atomic deduction: only succeeds if balance >= cost.
	updateQ := fmt.Sprintf(`
		UPDATE %susers SET balance_cents = balance_cents - $1, updated_at = NOW()
		WHERE id = $2 AND balance_cents >= $1
		RETURNING balance_cents
	`, prefix)
	err = tx.QueryRowContext(ctx, updateQ, costCents, userID).Scan(&newBalance)
	if err == sql.ErrNoRows {
		return 0, fmt.Errorf("portal: insufficient balance")
	}
	if err != nil {
		return 0, fmt.Errorf("portal: deduct balance: %w", err)
	}

	// Record transaction.
	insertQ := fmt.Sprintf(`
		INSERT INTO %stransactions (user_id, type, amount_cents, balance_after, description, reference_id)
		VALUES ($1, 'deduction', $2, $3, $4, $5)
	`, prefix)
	if _, err = tx.ExecContext(ctx, insertQ, userID, -costCents, newBalance, description, referenceID); err != nil {
		return 0, fmt.Errorf("portal: insert deduction tx: %w", err)
	}

	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("portal: commit deduction: %w", err)
	}
	return newBalance, nil
}

// Credit adds amount to user balance and records a transaction.
func (p *Portal) Credit(ctx context.Context, userID string, amountCents int64, txType, description, referenceID string, metadata []byte) (newBalance int64, err error) {
	if amountCents <= 0 {
		return 0, fmt.Errorf("portal: credit amount must be positive")
	}

	prefix := p.tablePrefix()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("portal: begin tx: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	updateQ := fmt.Sprintf(`
		UPDATE %susers SET balance_cents = balance_cents + $1, updated_at = NOW()
		WHERE id = $2
		RETURNING balance_cents
	`, prefix)
	err = tx.QueryRowContext(ctx, updateQ, amountCents, userID).Scan(&newBalance)
	if err == sql.ErrNoRows {
		return 0, fmt.Errorf("portal: user not found for credit")
	}
	if err != nil {
		return 0, fmt.Errorf("portal: credit balance: %w", err)
	}

	insertQ := fmt.Sprintf(`
		INSERT INTO %stransactions (user_id, type, amount_cents, balance_after, description, reference_id, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, prefix)
	if _, err = tx.ExecContext(ctx, insertQ, userID, txType, amountCents, newBalance, description, referenceID, metadata); err != nil {
		return 0, fmt.Errorf("portal: insert credit tx: %w", err)
	}

	if err = tx.Commit(); err != nil {
		return 0, fmt.Errorf("portal: commit credit: %w", err)
	}
	return newBalance, nil
}
