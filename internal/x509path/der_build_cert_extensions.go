// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package x509path

import (
	"crypto/x509"

	"encoding/asn1"
)

func extendedUsageOID(usage x509.ExtKeyUsage) (asn1.ObjectIdentifier, bool) {
	if usage == x509.ExtKeyUsageAny {
		return asn1.ObjectIdentifier{2, 5, 29, 37, 0}, true
	}
	standard := map[x509.ExtKeyUsage]int{
		x509.ExtKeyUsageServerAuth:      1,
		x509.ExtKeyUsageClientAuth:      2,
		x509.ExtKeyUsageCodeSigning:     3,
		x509.ExtKeyUsageEmailProtection: 4,
		x509.ExtKeyUsageIPSECEndSystem:  5,
		x509.ExtKeyUsageIPSECTunnel:     6,
		x509.ExtKeyUsageIPSECUser:       7,
		x509.ExtKeyUsageTimeStamping:    8,
		x509.ExtKeyUsageOCSPSigning:     9,
	}
	if arc, ok := standard[usage]; ok {
		return asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, arc}, true
	}
	switch usage {
	case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
		return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 3}, true
	case x509.ExtKeyUsageNetscapeServerGatedCrypto:
		return asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 4, 1}, true
	case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
		return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 22}, true
	case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
		return asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 61, 1, 1}, true
	default:
		return nil, false
	}
}
