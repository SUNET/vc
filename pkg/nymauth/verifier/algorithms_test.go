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
//
// Asserted on the curve comparison alone, not on Check as a whole.
// Check also refuses an algorithm whose prehash the circuits cannot
// carry, which today is every one but ESP256 - so a matching P-384
// pair reaches the curve comparison, passes it, and is then refused
// further down. What this pins is that the comparison follows the
// build: a matching pair is never refused FOR ITS CURVE, and a
// mismatched one always is.
func TestIssuerKeyIsCheckedAgainstTheBuildsAlgorithm(t *testing.T) {
	const curveMismatch = "the issuer key is on"

	for _, tc := range []struct {
		name     string
		curve    elliptic.Curve
		alg      string
		mismatch bool
	}{
		{"P-256 key, P-256 build", elliptic.P256(), nymauth.AlgES256, false},
		{"P-384 key, P-384 build", elliptic.P384(), nymauth.AlgES384, false},
		{"P-521 key, P-521 build", elliptic.P521(), nymauth.AlgES512, false},
		{"P-384 key, P-256 build", elliptic.P384(), nymauth.AlgES256, true},
		{"P-256 key, P-384 build", elliptic.P256(), nymauth.AlgES384, true},
		{"P-521 key, P-384 build", elliptic.P521(), nymauth.AlgES384, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := requestOn(t, tc.curve, tc.alg, tc.alg).Check()
			if !tc.mismatch {
				if err != nil {
					assert.NotContains(t, err.Error(), curveMismatch,
						"the key is on this build's curve, so whatever else Check says it must not be this")
				}
				return
			}
			require.Error(t, err)
			assert.ErrorContains(t, err, curveMismatch)
			assert.ErrorContains(t, err, tc.alg)
			assert.ErrorContains(t, err, tc.curve.Params().Name)
		})
	}

	// And ESP256 - the one pair that goes all the way through - still
	// passes Check whole, so the curve comparison has not quietly
	// become the only thing this test covers.
	assert.NoError(t, requestOn(t, elliptic.P256(), nymauth.AlgES256, nymauth.AlgES256).Check())
}

// A request may not carry a pair no circuit implements, whatever its
// key is on.
func TestRequestRefusesAMixedAlgorithmPair(t *testing.T) {
	err := requestOn(t, elliptic.P384(), nymauth.AlgES384, nymauth.AlgES256).Check()
	require.Error(t, err)
	assert.ErrorContains(t, err, "mixed algorithm pair")
}

// The challenge's COSE protected header follows the DEVICE algorithm.
//
// The header is part of the bytes the device signed, so it is part of
// the challenge: a build whose challenge was derived with another
// algorithm's header produces an e2 the prover never computed.
func TestChallengeHeaderFollowsTheDeviceAlgorithm(t *testing.T) {
	transcript, err := MdocSessionTranscript("https://verifier.example", "pOA0oqEAhLnqug2r7Ve4tQ", nil)
	require.NoError(t, err)

	es256, err := MdocChallenge(transcript, testDocType, nymauth.AlgES256)
	require.NoError(t, err)
	es384, err := MdocChallenge(transcript, testDocType, nymauth.AlgES384)
	require.NoError(t, err)
	assert.NotEqual(t, es256, es384, "the protected header is part of the signed bytes")

	// An empty device algorithm is the ESP256 one, byte for byte -
	// which is what keeps the shared conformance vectors passing.
	byDefault, err := MdocChallenge(transcript, testDocType, "")
	require.NoError(t, err)
	assert.Equal(t, es256, byDefault)

	// A device algorithm this build cannot make a header for is
	// refused rather than silently given ES256's.
	_, err = MdocChallenge(transcript, testDocType, "ES384")
	require.Error(t, err)
	assert.ErrorContains(t, err, "deprecated")
}

// THE DIGEST IS SHA-256 ONLY, and says so rather than handing back a
// number for a device whose signature is over something else.
//
// e2 is the digest the device signature is made over. An ESP384
// device signs over SHA-384, 48 bytes, and e2 is [32]byte through
// Request, NativeRequest, the Backend interface and the C ABI alike -
// so there is nothing to return. A SHA-256 digest would be a value no
// prover computed, and the proof would fail with nothing pointing at
// the hash.
func TestChallengeDigestRefusesAPrehashTheCircuitsCannotCarry(t *testing.T) {
	transcript, err := MdocSessionTranscript("https://verifier.example", "pOA0oqEAhLnqug2r7Ve4tQ", nil)
	require.NoError(t, err)

	for _, alg := range []string{nymauth.AlgES384, nymauth.AlgES512} {
		_, err := MdocChallengeDigest(transcript, testDocType, alg)
		require.Error(t, err, alg)
		assert.ErrorContains(t, err, alg)
		assert.ErrorContains(t, err, "32-byte SHA-256")
	}

	// ESP256 still derives, and an absent algorithm is that one.
	es256, err := MdocChallengeDigest(transcript, testDocType, nymauth.AlgES256)
	require.NoError(t, err)
	byDefault, err := MdocChallengeDigest(transcript, testDocType, "")
	require.NoError(t, err)
	assert.Equal(t, es256, byDefault)
}

// The refusal reaches Request.E2 and anything built on it, which is
// what the Native guard alone does not cover: Native sees only
// requests flattened for the Longfellow ABI, and Check runs E2 on
// every request whatever happens to it next.
func TestARequestOnAnUncarryableAlgorithmIsRefusedBeforeAnyBackend(t *testing.T) {
	for _, tc := range []struct {
		curve elliptic.Curve
		alg   string
	}{
		{elliptic.P384(), nymauth.AlgES384},
		{elliptic.P521(), nymauth.AlgES512},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			request := requestOn(t, tc.curve, tc.alg, tc.alg)

			// E2 itself, Check, and the flattening: all three, so no
			// path reaches a circuit with a digest it cannot use.
			_, err := request.E2()
			assert.ErrorContains(t, err, tc.alg)
			assert.ErrorContains(t, request.Check(), tc.alg)

			_, err = request.Native()
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.alg)
			assert.NotContains(t, err.Error(), "bytes wide",
				"this must name the algorithm, not a coordinate: the allowlist entry is where the fix is")
		})
	}

	// The P-256 build still flattens, and its coordinates are the
	// fixed width the ABI declares.
	native, err := requestOn(t, elliptic.P256(), nymauth.AlgES256, nymauth.AlgES256).Native()
	require.NoError(t, err)
	assert.Len(t, native.IssuerKeyX[:], coordinateBytes)
	assert.Len(t, native.IssuerKeyY[:], coordinateBytes)
}
