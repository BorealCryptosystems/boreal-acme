// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package x509path

import (
	"encoding/asn1"
	"time"
)

func validateName(der []byte) error {
	rdns, err := splitSequence(der)
	if err != nil {
		return ErrDER
	}
	for _, rdn := range rdns {
		if rdn.tag != 0x31 || len(rdn.value) == 0 {
			return ErrDER
		}
		for content := rdn.value; len(content) != 0; {
			attribute, rest, err := readElement(content)
			if err != nil || attribute.tag != 0x30 {
				return ErrDER
			}
			fields, err := splitSequence(attribute.full)
			if err != nil || len(fields) != 2 || fields[0].tag != 0x06 {
				return ErrDER
			}
			content = rest
		}
	}
	return nil
}

func parseRequiredTime(element derElement) (time.Time, error) {
	if !timeTag(element.tag) {
		return time.Time{}, ErrDER
	}
	var value time.Time
	rest, err := asn1.Unmarshal(element.full, &value)
	if err != nil || len(rest) != 0 || value.IsZero() {
		return time.Time{}, ErrDER
	}
	return value, nil
}

func validCertificateSerial(element derElement) bool {
	return element.tag == 0x02 && len(element.value) > 0 && len(element.value) <= 20 &&
		element.value[0]&0x80 == 0 &&
		!(len(element.value) == 1 && element.value[0] == 0)
}
