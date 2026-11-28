/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package warrant

import (
	"context"
	"testing"
)

// A request whose context has ended is denied before its nonce is consumed, so the same principal
// is still authorized once under a live context.
func TestAnEndedContextIsDeniedWithoutSpendingTheNonce(t *testing.T) {
	v, _ := NewVerifier()
	a := newAuthz(t, v, fixedClock(5000))
	p := mustMint(t, v, withNonce(baseAssertion(), "nonce-ctx-01"))
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Authorize(ended, p, "device.read", "acme"); err == nil {
		t.Fatal("a request whose context had ended was authorized")
	}
	if _, err := a.Authorize(context.Background(), p, "device.read", "acme"); err != nil {
		t.Fatalf("the principal was refused under a live context after the ended one: %v", err)
	}
	if _, err := a.Authorize(context.Background(), p, "device.read", "acme"); err == nil {
		t.Fatal("the nonce was consumed twice")
	}
}
