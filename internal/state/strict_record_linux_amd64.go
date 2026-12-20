// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/json"
)

// decodeStateRecord accepts exactly the encoding emitted by the local writer.
// A different spelling, duplicate key or unknown field is not silently
// absorbed into a state transition.
func decodeStateRecord[T any](data []byte, value *T) error {
	if err := json.Unmarshal(data, value); err != nil {
		return ErrState
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, data) {
		return ErrState
	}
	return nil
}
