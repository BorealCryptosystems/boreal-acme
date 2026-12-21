// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package x509path

import (
	"bytes"
)

// pathCRLPoint preserves the signed distribution point choices. An absent
// reason mask means all reasons, while an absent issuer means the certificate
// issuer. A relative RDN is resolved against the CRL issuer during matching.
type pathCRLPoint struct {
	names       []pathName
	relativeRDN []byte
	reasons     pathReasonMask
	hasReasons  bool
	crlIssuer   []byte
}

func readCRLNameChoice(value []byte, limits DERLimits) ([]pathName, []byte, error) {
	choice, rest, err := readElement(value)
	if err != nil || len(rest) != 0 {
		return nil, nil, ErrChain
	}
	switch choice.tag {
	case 0xa0:
		if len(choice.value) == 0 {
			return nil, nil, ErrChain
		}
		names, err := readPathNames(wrapDER(0x30, choice.value), limits)
		if err != nil {
			return nil, nil, ErrChain
		}
		return names, nil, nil
	case 0xa1:
		if len(choice.value) == 0 {
			return nil, nil, ErrChain
		}
		rdn := wrapDER(0x31, choice.value)
		if validateName(wrapDER(0x30, rdn)) != nil {
			return nil, nil, ErrChain
		}
		return nil, rdn, nil
	default:
		return nil, nil, ErrChain
	}
}

func readCRLIssuerNames(value []byte, limits DERLimits) ([]byte, error) {
	names, err := readPathNames(wrapDER(0x30, value), limits)
	if err != nil || len(names) != 1 || names[0].tag != 0xa4 {
		return nil, ErrChain
	}
	return bytes.Clone(names[0].value), nil
}

func readExtendedCRLDistributionPoints(der []byte, limits DERLimits) ([]pathCRLPoint, error) {
	if validateDER(der, limits) != nil {
		return nil, ErrChain
	}
	points, err := splitSequence(der)
	if err != nil || len(points) == 0 || len(points) > limits.MaxElements {
		return nil, ErrChain
	}
	result := make([]pathCRLPoint, 0, len(points))
	for _, encoded := range points {
		fields, err := splitSequence(encoded.full)
		if err != nil || len(fields) == 0 || len(fields) > 3 {
			return nil, ErrChain
		}
		point := pathCRLPoint{reasons: pathAllReasons}
		previous := -1
		for _, field := range fields {
			order := -1
			switch field.tag {
			case 0xa0:
				order = 0
				point.names, point.relativeRDN, err = readCRLNameChoice(field.value, limits)
			case 0x81:
				order = 1
				point.reasons, err = readPathReasonFlags(field.value)
				point.hasReasons = true
			case 0xa2:
				order = 2
				point.crlIssuer, err = readCRLIssuerNames(field.value, limits)
			default:
				return nil, ErrChain
			}
			if err != nil || order <= previous {
				return nil, ErrChain
			}
			previous = order
		}
		if len(point.names) == 0 && len(point.relativeRDN) == 0 && len(point.crlIssuer) == 0 {
			return nil, ErrChain
		}
		result = append(result, point)
	}
	return result, nil
}
