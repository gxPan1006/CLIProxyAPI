package portal

import (
	"context"
	"database/sql"
	"fmt"
	"path"
	"sort"
)

// PricingRule defines per-model token pricing.
type PricingRule struct {
	ID             string `json:"id"`
	ModelPattern   string `json:"model_pattern"`
	InputPerMtok   int64  `json:"input_per_mtok"`
	OutputPerMtok  int64  `json:"output_per_mtok"`
	CachedPerMtok  int64  `json:"cached_per_mtok"`
	Priority       int    `json:"priority"`
	IsActive       bool   `json:"is_active"`
}

// MatchPricingRule finds the best matching pricing rule for a model name.
// It first attempts an exact match, then glob pattern match, returning the
// highest priority rule.
func (p *Portal) MatchPricingRule(ctx context.Context, model string) (*PricingRule, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		SELECT id, model_pattern, input_per_mtok, output_per_mtok, cached_per_mtok, priority, is_active
		FROM %spricing_rules WHERE is_active = true ORDER BY priority DESC
	`, prefix)

	rows, err := p.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("portal: query pricing rules: %w", err)
	}
	defer rows.Close()

	var rules []PricingRule
	for rows.Next() {
		var r PricingRule
		if err := rows.Scan(&r.ID, &r.ModelPattern, &r.InputPerMtok, &r.OutputPerMtok, &r.CachedPerMtok, &r.Priority, &r.IsActive); err != nil {
			return nil, fmt.Errorf("portal: scan pricing rule: %w", err)
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Sort by priority descending.
	sort.Slice(rules, func(i, j int) bool { return rules[i].Priority > rules[j].Priority })

	// Exact match first.
	for i := range rules {
		if rules[i].ModelPattern == model {
			return &rules[i], nil
		}
	}

	// Glob pattern match.
	for i := range rules {
		matched, err := path.Match(rules[i].ModelPattern, model)
		if err != nil {
			continue // invalid pattern, skip
		}
		if matched {
			return &rules[i], nil
		}
	}

	return nil, nil // no rule matched
}

// CalculateCost computes cost in cents for token usage against a model.
// Returns 0 if no pricing rule matches.
func (p *Portal) CalculateCost(ctx context.Context, model string, inputTokens, outputTokens, cachedTokens int64) (int64, error) {
	rule, err := p.MatchPricingRule(ctx, model)
	if err != nil {
		return 0, err
	}
	if rule == nil {
		return 0, nil
	}

	// Cost = tokens * rate_per_million_tokens / 1_000_000
	// All amounts in cents (BIGINT). Use integer arithmetic to avoid float issues.
	cost := (inputTokens * rule.InputPerMtok / 1_000_000) +
		(outputTokens * rule.OutputPerMtok / 1_000_000) +
		(cachedTokens * rule.CachedPerMtok / 1_000_000)

	if cost < 0 {
		cost = 0
	}
	return cost, nil
}

// ListPricingRules returns all pricing rules ordered by priority desc.
func (p *Portal) ListPricingRules(ctx context.Context) ([]PricingRule, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`
		SELECT id, model_pattern, input_per_mtok, output_per_mtok, cached_per_mtok, priority, is_active
		FROM %spricing_rules ORDER BY priority DESC, model_pattern
	`, prefix)

	rows, err := p.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("portal: list pricing rules: %w", err)
	}
	defer rows.Close()

	var rules []PricingRule
	for rows.Next() {
		var r PricingRule
		if err := rows.Scan(&r.ID, &r.ModelPattern, &r.InputPerMtok, &r.OutputPerMtok, &r.CachedPerMtok, &r.Priority, &r.IsActive); err != nil {
			return nil, fmt.Errorf("portal: scan pricing rule: %w", err)
		}
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

// UpsertPricingRule creates or updates a pricing rule.
func (p *Portal) UpsertPricingRule(ctx context.Context, rule PricingRule) error {
	prefix := p.tablePrefix()
	if rule.ID == "" {
		query := fmt.Sprintf(`
			INSERT INTO %spricing_rules (model_pattern, input_per_mtok, output_per_mtok, cached_per_mtok, priority, is_active)
			VALUES ($1, $2, $3, $4, $5, $6)
		`, prefix)
		_, err := p.db.ExecContext(ctx, query, rule.ModelPattern, rule.InputPerMtok, rule.OutputPerMtok, rule.CachedPerMtok, rule.Priority, rule.IsActive)
		return err
	}

	query := fmt.Sprintf(`
		UPDATE %spricing_rules SET model_pattern=$1, input_per_mtok=$2, output_per_mtok=$3, cached_per_mtok=$4, priority=$5, is_active=$6, updated_at=NOW()
		WHERE id=$7
	`, prefix)
	_, err := p.db.ExecContext(ctx, query, rule.ModelPattern, rule.InputPerMtok, rule.OutputPerMtok, rule.CachedPerMtok, rule.Priority, rule.IsActive, rule.ID)
	return err
}

// CheckStripeEventProcessed returns true if the Stripe event has already been processed.
func (p *Portal) CheckStripeEventProcessed(ctx context.Context, eventID string) (bool, error) {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`SELECT 1 FROM %sstripe_events WHERE event_id = $1`, prefix)
	var dummy int
	err := p.db.QueryRowContext(ctx, query, eventID).Scan(&dummy)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// MarkStripeEventProcessed records a Stripe event as processed for idempotency.
func (p *Portal) MarkStripeEventProcessed(ctx context.Context, eventID, eventType string) error {
	prefix := p.tablePrefix()
	query := fmt.Sprintf(`INSERT INTO %sstripe_events (event_id, event_type) VALUES ($1, $2) ON CONFLICT DO NOTHING`, prefix)
	_, err := p.db.ExecContext(ctx, query, eventID, eventType)
	return err
}
