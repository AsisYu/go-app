package envelopev2test

// Fixed cryptographic vectors are kept as hex so every implementation test
// decodes exactly the same bytes. They cover primitives only; canonical
// Envelope v2 wire vectors must come from the frozen wire-format contract.
const (
	// RFC 8032, section 7.1, TEST 1 (empty message).
	Ed25519RFC8032SeedHex      = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	Ed25519RFC8032PublicKeyHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	Ed25519RFC8032MessageHex   = ""
	Ed25519RFC8032SignatureHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

	// RFC 5869, test case 1; IKM is 22 bytes of 0x0b and output length is 42.
	HKDFRFC5869SaltHex = "000102030405060708090a0b0c"
	HKDFRFC5869InfoHex = "f0f1f2f3f4f5f6f7f8f9"
	HKDFRFC5869OKMHex  = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"

	// NIST GCM revised test vectors, AES-256 zero-key case with 16 zero bytes.
	AES256GCMNISTKeyHex        = "0000000000000000000000000000000000000000000000000000000000000000"
	AES256GCMNISTNonceHex      = "000000000000000000000000"
	AES256GCMNISTPlaintextHex  = "00000000000000000000000000000000"
	AES256GCMNISTCiphertextHex = "cea7403d4d606b6e074ec5d3baf39d18"
	AES256GCMNISTTagHex        = "d0d1c8a799996bf0265b98b5d48ab919"
)
