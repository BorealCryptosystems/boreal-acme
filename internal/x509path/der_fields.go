// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package x509path

// DERExtension preserves the original identifier and extnValue octets. OID
// includes the DER tag and length; Value is the content of the OCTET STRING.
// This representation supports canonical OID arcs outside Go's int range.
type DERExtension struct {
	OID      []byte
	Critical bool
	Value    []byte
}
