package verifier

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/SUNET/vc/pkg/nymauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requestOn is testRequest with the issuer key on a named curve and
// the request stating the build it is to be checked against.
func requestOn(t *testing.T, curve elliptic.Curve, issuerAlg, deviceAlg string) Request {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	request := testRequest(t)
	request.IssuerKey = &key.PublicKey
	request.IssuerAlg = issuerAlg
	request.DeviceAlg = deviceAlg
	return request
}

// A request that names no algorithms is a P-256 request, which is
// every deployment that predates these fields.
func TestRequestWithNoAlgorithmsIsStillCheckedAgainstP256(t *testing.T) {
	assert.NoError(t, testRequest(t).Check())

	onP384 := requestOn(t, elliptic.P384(), "", "")
	err := onP384.Check()
	require.Error(t, err, "a P-384 key must not pass a request that names no algorithm")
	assert.ErrorContains(t, err, nymauth.AlgES256)
	assert.ErrorContains(t, err, "P-384")
}

// THE CHECK THAT MOVED: the issuer key is compared against the
// algorithm the SELECTED BUILD was built for, not against a constant.
// A P-384 credential checked by a P-256 build would be verified under
// arithmetic its key was never on.
func TestIssuerKeyIsCheckedAgainstTheBuildsAlgorithm(t *testing.T) {
	for _, tc := range []struct {
		name  string
		curve elliptic.Curve
		alg   string
		ok    bool
	}{
		{"P-256 key, P-256 build", elliptic.P256(), nymauth.AlgES256, true},
		{"P-384 key, P-384 build", elliptic.P384(), nymauth.AlgES384, true},
		{"P-521 key, P-521 build", elliptic.P521(), nymauth.AlgES512, true},
		{"P-384 key, P-256 build", elliptic.P384(), nymauth.AlgES256, false},
		{"P-256 key, P-384 build", elliptic.P256(), nymauth.AlgES384, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := requestOn(t, tc.curve, tc.alg, tc.alg).Check()
			if tc.ok {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorContains(t, err, "the issuer key is on")
			assert.ErrorContains(t, err, tc.alg)
		})
	}
}

// A request may not carry a pair no circuit implements, whatever its
// key is on.
func TestRequestRefusesAMixedAlgorithmPair(t *testing.T) {
	err := requestOn(t, elliptic.P384(), nymauth.AlgES384, nymauth.AlgES256).Check()
	require.Error(t, err)
	assert.ErrorContains(t, err, "mixed algorithm pair")
}

// The challenge's COSE protected header follows the DEVICE algorithm,
// so two builds derive different e2 from one session.
//
// This is the quiet one. The header is part of the bytes the device
// signed, so a P-384 build whose challenge was derived with ES256's
// header produces an e2 the prover never computed - and that surfaces
// as a proof that did not verify, with nothing pointing at the header.
func TestChallengeDigestFollowsTheDeviceAlgorithm(t *testing.T) {
	transcript, err := MdocSessionTranscript("https://verifier.example", "pOA0oqEAhLnqug2r7Ve4tQ", nil)
	require.NoError(t, err)

	es256, err := MdocChallengeDigest(transcript, testDocType, nymauth.AlgES256)
	require.NoError(t, err)
	es384, err := MdocChallengeDigest(transcript, testDocType, nymauth.AlgES384)
	require.NoError(t, err)

	assert.NotEqual(t, es256, es384,
		"the protected header is part of the signed bytes, so the digests must differ")

	// An empty device algorithm is the ESP256 one, byte for byte -
	// which is what keeps the shared conformance vectors passing.
	byDefault, err := MdocChallengeDigest(transcript, testDocType, "")
	require.NoError(t, err)
	assert.Equal(t, es256, byDefault)

	// And a device algorithm this build cannot make a header for is
	// refused rather than silently given ES256's.
	_, err = MdocChallengeDigest(transcript, testDocType, "ES384")
	require.Error(t, err)
	assert.ErrorContains(t, err, "deprecated")
}

// The C ABI carries a 32-byte coordinate and nothing else. A build for
// another curve is refused by NAME, at the flattening, rather than
// reported as a coordinate that is too wide.
func TestNativeRefusesABuildThisABICannotCarry(t *testing.T) {
	_, err := requestOn(t, elliptic.P384(), nymauth.AlgES384, nymauth.AlgES384).Native()
	require.Error(t, err)
	assert.ErrorContains(t, err, nymauth.AlgES384)
	assert.ErrorContains(t, err, nymauth.AlgES256)
	assert.NotContains(t, err.Error(), "bytes wide",
		"this must name the build, not the coordinate: the entry is where the fix is")

	// The P-256 build still flattens, and its coordinates are the
	// fixed width the ABI declares.
	native, err := requestOn(t, elliptic.P256(), nymauth.AlgES256, nymauth.AlgES256).Native()
	require.NoError(t, err)
	assert.Len(t, native.IssuerKeyX[:], coordinateBytes)
	assert.Len(t, native.IssuerKeyY[:], coordinateBytes)
}
