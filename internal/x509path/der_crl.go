// Adapted for the standalone Boreal ACME client. See PROVENANCE.tsv.
package x509path

func timeTag(tag byte) bool { return tag == 0x17 || tag == 0x18 }
