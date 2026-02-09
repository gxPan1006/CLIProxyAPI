package handlers

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/stripe/stripe-go/v82"
	"github.com/stripe/stripe-go/v82/checkout/session"
)

// CreateTopUp handles POST /v0/portal/topup.
// It creates a Stripe Checkout session for the requested amount.
func (h *PortalHandler) CreateTopUp(c *gin.Context) {
	userID := c.GetString("portal_user_id")
	email := c.GetString("portal_email")

	var req struct {
		AmountCents int64 `json:"amount_cents"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.AmountCents <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "valid amount_cents required"})
		return
	}

	// Validate against allowed amounts.
	allowed := h.Portal.Config().TopupAmounts
	if len(allowed) > 0 {
		found := false
		for _, a := range allowed {
			if int64(a) == req.AmountCents {
				found = true
				break
			}
		}
		if !found {
			c.JSON(http.StatusBadRequest, gin.H{
				"error":           "amount not in allowed list",
				"allowed_amounts": allowed,
			})
			return
		}
	}

	// Set Stripe secret key.
	stripe.Key = h.Portal.Config().StripeSecretKey

	portalBase := h.Portal.Config().PortalBaseURL
	if portalBase == "" {
		portalBase = "http://localhost"
	}

	params := &stripe.CheckoutSessionParams{
		Mode: stripe.String(string(stripe.CheckoutSessionModePayment)),
		LineItems: []*stripe.CheckoutSessionLineItemParams{
			{
				PriceData: &stripe.CheckoutSessionLineItemPriceDataParams{
					Currency:   stripe.String("usd"),
					UnitAmount: stripe.Int64(req.AmountCents),
					ProductData: &stripe.CheckoutSessionLineItemPriceDataProductDataParams{
						Name: stripe.String("Account Top-Up"),
					},
				},
				Quantity: stripe.Int64(1),
			},
		},
		CustomerEmail: stripe.String(email),
		SuccessURL:    stripe.String(fmt.Sprintf("%s/#/topup/success", portalBase)),
		CancelURL:     stripe.String(fmt.Sprintf("%s/#/topup/cancel", portalBase)),
	}
	params.AddMetadata("user_id", userID)
	params.AddMetadata("amount_cents", fmt.Sprintf("%d", req.AmountCents))

	s, err := session.New(params)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create checkout session"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"checkout_url": s.URL})
}
