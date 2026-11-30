/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package partitionid_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/bbmumford/warrant/partitionid"
)

// The grammar admits 1 to MaxLen bytes of a-z, 0-9, '_' and '-', and nothing a case
// fold, a trim or a wider alphabet would make of a valid id.
func TestTheGrammarAdmitsOnlyLowerCaseLettersDigitsUnderscoreAndHyphen(t *testing.T) {
	for _, id := range []string{
		"a", "orbtr", "part_1", "acme-co", "0", "-", "_",
		"0f3a9c2e4b5d6a7f8e9d0c1b2a3f4e5d",
		strings.Repeat("z", partitionid.MaxLen),
	} {
		if !partitionid.Valid(id) {
			t.Errorf("Valid(%q) = false, want true", id)
		}
		if err := partitionid.Check(id); err != nil {
			t.Errorf("Check(%q) = %v, want nil", id, err)
		}
	}
	for _, id := range []string{
		"", "Acme", "ACME", "acme.com", " acme", "acme ", "ac me", "acme/1", "acme:1", "*",
		"pärt", "acme\n", "acme\x00",
		strings.Repeat("z", partitionid.MaxLen+1),
	} {
		if partitionid.Valid(id) {
			t.Errorf("Valid(%q) = true, want false", id)
		}
		err := partitionid.Check(id)
		if !errors.Is(err, partitionid.ErrInvalid) {
			t.Errorf("Check(%q) = %v, want an error unwrapping to ErrInvalid", id, err)
		}
	}
}
