//go:build pkcs11

package pki_test

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"testing"

	"github.com/SUNET/vc/pkg/pki"

	"github.com/stretchr/testify/require"
)

// An RSA signature from the HSM must verify under a standard RS256/384/512
// verifier - the only property that matters, since every consumer of a JWS
// this signer produces is one.
//
// It did not. Sign hashed the data and then handed the digest to
// CKM_SHA256_RSA_PKCS, a mechanism that hashes its own input, so the token
// signed SHA-256 OF THE DIGEST. The result is well-formed, the HSM reports
// success, and nothing anywhere accepts it. The fix is the padding-only
// CKM_RSA_PKCS with a DigestInfo built by the caller, which is how
// keyloader_pkcs11.go already signs.
//
// Measured against a real token, because what is under test is what the
// module does with the mechanism, not what the source says.
func TestPKCS11Signer_RSASignatureVerifiesWithAStandardVerifier(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	hsm := setupLocalSoftHSM2(t)
	useSoftHSMConf(t, hsm)
	hsm.generateKeyPair(t, "RSA", "rsa-standard-verify")

	signer, err := pki.NewPKCS11Signer(&pki.PKCS11Config{
		ModulePath: hsm.modulePath,
		SlotID:     hsm.slotID,
		PIN:        hsm.userPIN,
		KeyLabel:   "rsa-standard-verify",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = signer.Close() })

	public, ok := signer.PublicKey().(*rsa.PublicKey)
	require.True(t, ok, "an RSA key must present an *rsa.PublicKey")
	require.Equal(t, "RS256", signer.Algorithm())

	data := []byte("the payload a relying party will verify")

	sig, err := signer.Sign(t.Context(), data)
	require.NoError(t, err)

	digest := sha256.Sum256(data)
	require.NoError(t,
		rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], sig),
		"a standard RS256 verifier rejects the HSM's signature")

	// The failure this replaced: a signature over the digest of the digest.
	// Asserting it does NOT verify keeps the test honest if the mechanism
	// is ever changed back.
	doubled := sha256.Sum256(digest[:])
	require.Error(t,
		rsa.VerifyPKCS1v15(public, crypto.SHA256, doubled[:], sig),
		"the signature covers a double hash, which is the bug this test exists for")

	// A different payload must not verify, so the check above cannot pass
	// for a signer that ignores its input. Same hash as the signature, or
	// the rejection would only prove that SHA-384 is not SHA-256.
	otherDigest := sha256.Sum256([]byte("a different payload"))
	require.Error(t,
		rsa.VerifyPKCS1v15(public, crypto.SHA256, otherDigest[:], sig))
}
