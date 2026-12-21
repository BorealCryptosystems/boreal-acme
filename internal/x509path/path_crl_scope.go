// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package x509path

func directCRLDistributionNames(points []pathCRLPoint, limits DERLimits) ([]string, error) {
	var names []string
	for _, point := range points {
		if point.hasReasons || len(point.crlIssuer) != 0 ||
			len(point.relativeRDN) != 0 || len(point.names) == 0 {
			return nil, ErrChain
		}
		for _, name := range point.names {
			if name.tag != 0x86 {
				return nil, ErrChain
			}
			names = append(names, string(name.value))
			if len(names) > limits.MaxElements {
				return nil, ErrChain
			}
		}
	}
	return names, nil
}
