package nymauth

import (
	"crypto"
	"crypto/elliptic"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The COSE protected headers are the DEPRECATED polymorphic values the
// wire carries, not the identifiers' own RFC 9864 values.
//
// This is the one fact in the vocabulary that looks like a mistake. An
// mdoc device signature carries the RFC 9053 algorithm - ESP256's
// signature is made under {1: -7} - while RFC 9864 registered -9 for
// the identifier ESP256 itself. The circuit's challenge is a digest of
// the Sig_structure holding these bytes, so "correcting" them to the
// fully-specified values would change e2 and silently stop every proof
// from verifying.
func TestCOSEProtectedHeadersAreTheWireValues(t *testing.T) {
	for _, tc := range []struct {
		id        string
		wire      int64
		specified int64
	}{
		{AlgES256, -7, -9},
		{AlgES384, -35, -51},
		{AlgES512, -36, -52},
	} {
		t.Run(tc.id, func(t *testing.T) {
			alg, err := ResolveAlgorithm(tc.id)
			require.NoError(t, err)

			var header map[int64]int64
			require.NoError(t, cbor.Unmarshal(alg.COSEProtected, &header))
			require.Len(t, header, 1, "the protected header is {1: alg} and nothing else")

			assert.Equal(t, tc.wire, header[1],
				"%s signs under the RFC 9053 algorithm, which is what an mdoc device signature carries", tc.id)
			assert.NotEqual(t, tc.specified, header[1],
				"%s's own RFC 9864 COSE value is %d, which is NOT what the wire carries; see SignatureAlgorithm.COSEProtected",
				tc.id, tc.specified)
		})
	}
}

// The coordinate width is the curve's field, which is what the
// circuits take Q in. P-521 is 66 bytes and not 64 - the rounding is
// the whole reason this is stated rather than derived from the name.
func TestCoordinateWidthFollowsTheCurve(t *testing.T) {
	for _, id := range Algorithms() {
		alg, err := ResolveAlgorithm(id)
		require.NoError(t, err)
		want := (alg.Curve.Params().BitSize + 7) / 8
		assert.Equal(t, want, alg.CoordinateBytes, "%s is on %s", id, alg.Curve.Params().Name)
	}
}

// An ABSENT identifier reads as ESP256, which is the catalog's
// transition rule for entries written before the fields existed.
func TestAbsentAlgorithmIsTheDefault(t *testing.T) {
	alg, err := ResolveAlgorithm("")
	require.NoError(t, err)
	assert.Equal(t, AlgES256, alg.ID)
	assert.Equal(t, elliptic.P256(), alg.Curve)
}

// An identifier this build does not implement is REFUSED, never read
// as the default. Reading an unknown name as ESP256 is how a key gets
// checked against arithmetic it was never on.
func TestUnknownAlgorithmIsRefusedRatherThanDefaulted(t *testing.T) {
	for _, id := range []string{"P-256", "ESB256", "Ed25519", "ML-DSA-65", "RS256", "esp256"} {
		_, err := ResolveAlgorithm(id)
		require.Error(t, err, "%q must not resolve", id)
		assert.ErrorContains(t, err, "not a signature algorithm this build implements")
	}
}

// A deprecated polymorphic identifier names no curve, so it is refused
// with the fully-specified replacement named - an operator who wrote
// the COSE name needs to be told which one to write instead.
func TestDeprecatedAlgorithmNamesItsReplacement(t *testing.T) {
	for id, replacement := range map[string]string{
		"ES256": AlgES256,
		"ES384": AlgES384,
		"ES512": AlgES512,
		"EdDSA": "Ed25519 or Ed448",
	} {
		_, err := ResolveAlgorithm(id)
		require.Error(t, err, "%q must not resolve", id)
		assert.ErrorContains(t, err, "deprecated")
		assert.ErrorContains(t, err, replacement)
	}
}

// A mixed pair is refused and both sides are named. The catalog can
// express one, and whether such a circuit handles both natively or
// emulates one is open: a verifier that picked a side would check half
// the statement against the wrong arithmetic.
func TestMixedAlgorithmPairIsRefused(t *testing.T) {
	_, _, err := CheckAlgorithmPair(AlgES384, AlgES256)
	require.Error(t, err)
	assert.ErrorContains(t, err, "mixed algorithm pair")
	assert.ErrorContains(t, err, AlgES384)
	assert.ErrorContains(t, err, AlgES256)

	issuer, device, err := CheckAlgorithmPair(AlgES384, AlgES384)
	require.NoError(t, err)
	assert.Equal(t, AlgES384, issuer.ID)
	assert.Equal(t, AlgES384, device.ID)

	// Two empties are one pair, not a mismatch.
	issuer, device, err = CheckAlgorithmPair("", "")
	require.NoError(t, err)
	assert.Equal(t, AlgES256, issuer.ID)
	assert.Equal(t, AlgES256, device.ID)
}

// A resolved issuer key selects its build by curve.
func TestAlgorithmForCurve(t *testing.T) {
	for curve, want := range map[elliptic.Curve]string{
		elliptic.P256(): AlgES256,
		elliptic.P384(): AlgES384,
		elliptic.P521(): AlgES512,
	} {
		alg, err := AlgorithmForCurve(curve)
		require.NoError(t, err, curve.Params().Name)
		assert.Equal(t, want, alg.ID)
	}

	_, err := AlgorithmForCurve(nil)
	assert.ErrorContains(t, err, "names no curve")

	// A curve with no algorithm here is an error, not P-256.
	_, err = AlgorithmForCurve(elliptic.P224())
	require.Error(t, err)
	assert.ErrorContains(t, err, "P-224")
}

// A lookup hands back its OWN header bytes, not the table's.
//
// The struct goes out by value but a slice header does not, so a
// caller that wrote through COSEProtected would change the protected
// header every later challenge is built from. That is not a crash:
// it is a wrong header, which makes a challenge no prover computed,
// and unrelated proofs start failing to verify with nothing pointing
// here.
func TestLookupsDoNotShareTheirHeaderBytes(t *testing.T) {
	first, err := ResolveAlgorithm(AlgES256)
	require.NoError(t, err)
	want := slices.Clone(first.COSEProtected)

	first.COSEProtected[len(first.COSEProtected)-1] = 0xff

	second, err := ResolveAlgorithm(AlgES256)
	require.NoError(t, err)
	assert.Equal(t, want, second.COSEProtected, "ResolveAlgorithm handed out the table's own slice")

	// AlgorithmForCurve is the other way in, and must not be the one
	// lookup that shares.
	byCurve, err := AlgorithmForCurve(elliptic.P256())
	require.NoError(t, err)
	assert.Equal(t, want, byCurve.COSEProtected, "AlgorithmForCurve handed out the table's own slice")

	byCurve.COSEProtected[0] = 0xff
	again, err := ResolveAlgorithm(AlgES256)
	require.NoError(t, err)
	assert.Equal(t, want, again.COSEProtected)
}

// The hash follows the curve, which is what makes a device
// signature's prehash decidable from the identifier alone.
func TestHashFollowsTheCurve(t *testing.T) {
	for id, want := range map[string]crypto.Hash{
		AlgES256: crypto.SHA256,
		AlgES384: crypto.SHA384,
		AlgES512: crypto.SHA512,
	} {
		alg, err := ResolveAlgorithm(id)
		require.NoError(t, err)
		assert.Equal(t, want, alg.Hash, id)
		assert.True(t, alg.Hash.Available(), "%s's hash must be linked in", id)
	}
}
