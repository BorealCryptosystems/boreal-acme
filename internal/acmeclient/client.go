// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package acmeclient

import (
	"fmt"
	"io"
)

const maxClientResponseBytes int64 = 16 << 20

func readLimitedClientBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("CA response exceeds %d bytes", limit)
	}
	return data, nil
}
