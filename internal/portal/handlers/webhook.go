package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/stripe/stripe-go/v82"
	"github.com/stripe/stripe-go/v82/webhook"
	log "github.com/sirupsen/logrus"
)

// StripeWebhook handles POST /v0/portal/stripe/webhook.
func (h *PortalHandler) StripeWebhook(c *gin.Context) {
	body, err := io.ReadAll(c.Request.Body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read body"})
		return
	}

	sig := c.GetHeader("Stripe-Signature")
	secret := h.Portal.Config().StripeWebhookSecret

	event, err := webhook.ConstructEvent(body, sig, secret)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid signature"})
		return
	}

	// Idempotency check.
	processed, err := h.Portal.CheckStripeEventProcessed(c.Request.Context(), event.ID)
	if err != nil {
		log.WithError(err).Error("portal: failed to check stripe event idempotency")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
		return
	}
	if processed {
		c.JSON(http.StatusOK, gin.H{"message": "already processed"})
		return
	}

	switch event.Type {
	case "checkout.session.completed":
		h.handleCheckoutCompleted(c, &event)
	default:
		// Acknowledge but ignore unhandled event types.
		c.JSON(http.StatusOK, gin.H{"message": "event type ignored"})
	}
}

func (h *PortalHandler) handleCheckoutCompleted(c *gin.Context, event *stripe.Event) {
	var session stripe.CheckoutSession
	if err := json.Unmarshal(event.Data.Raw, &session); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to parse session"})
		return
	}

	userID := session.Metadata["user_id"]
	amountStr := session.Metadata["amount_cents"]
	if userID == "" || amountStr == "" {
		log.Warn("portal: checkout.session.completed missing metadata")
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing metadata"})
		return
	}

	amountCents, err := strconv.ParseInt(amountStr, 10, 64)
	if err != nil || amountCents <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid amount"})
		return
	}

	ctx := c.Request.Context()

	// Credit balance.
	metadata, _ := json.Marshal(map[string]string{
		"stripe_session_id": session.ID,
		"stripe_event_id":   event.ID,
	})
	_, err = h.Portal.Credit(ctx, userID, amountCents, "topup", "Stripe top-up", event.ID, metadata)
	if err != nil {
		log.WithError(err).Error("portal: failed to credit balance from stripe webhook")
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to credit balance"})
		return
	}

	// Mark event as processed.
	if err := h.Portal.MarkStripeEventProcessed(ctx, event.ID, string(event.Type)); err != nil {
		log.WithError(err).Error("portal: failed to mark stripe event processed")
	}

	c.JSON(http.StatusOK, gin.H{"message": "balance credited"})
}
