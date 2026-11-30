/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

// Package partitionid is the grammar of a partition id. warrant's Authorize binds a
// principal to its partition only when the partition passes Valid, and the code that
// mints a partition id refuses one that fails Check, so every partition that can be
// created is one a principal can be authorized in. It imports only the standard
// library, so a package that mints partitions takes the rule without taking warrant's
// own dependencies.
package partitionid

import (
	"errors"
	"fmt"
)

// MaxLen is the longest partition id, in bytes.
const MaxLen = 64

// ErrInvalid is what Check's refusal unwraps to.
var ErrInvalid = errors.New("partitionid: not a partition id")

// Valid reports whether id is a partition id: 1 to MaxLen bytes, each a lower-case
// ASCII letter, a digit, '_' or '-'. Nothing else is folded or trimmed, so an id that
// differs from a valid one only by case or by surrounding space is refused rather than
// read as that one.
func Valid(id string) bool {
	if id == "" || len(id) > MaxLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// Check returns nil for a valid id and otherwise an error naming it that unwraps to
// ErrInvalid. A minting path calls it before it writes anything under the id.
func Check(id string) error {
	if Valid(id) {
		return nil
	}
	return fmt.Errorf("%w: %q (want 1 to %d of a-z, 0-9, '_' and '-')", ErrInvalid, id, MaxLen)
}
