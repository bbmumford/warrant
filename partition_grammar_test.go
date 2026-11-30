/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package warrant

import (
	"context"
	"fmt"
	"testing"

	"github.com/bbmumford/warrant/partitionid"
)

// A partition-bound route binds a principal to its partition exactly when the partition-id
// grammar admits the id: an id a mint would refuse is denied, and every id it admits is bound.
func TestAPartitionBoundRouteBindsExactlyTheIDsThePartitionGrammarAdmits(t *testing.T) {
	v, _ := NewVerifier()
	a := newAuthz(t, v, fixedClock(5000))
	for i, id := range []string{"acme", "part_1", "a-b", "0f3a9c2e", "Acme", "acme.com", "acme ", "*", "pärt"} {
		as := baseAssertion()
		as.Partition = id
		as.Nonce = fmt.Sprintf("nonce-grammar-%02d", i)
		_, err := a.Authorize(context.Background(), mustMint(t, v, as), "device.read", id)
		if want := partitionid.Valid(id); (err == nil) != want {
			t.Errorf("partition %q: Authorize = %v, want bound=%v", id, err, want)
		}
		if err != nil && !denied(err) {
			t.Errorf("partition %q: refusal %v is not ErrDenied", id, err)
		}
	}
}
