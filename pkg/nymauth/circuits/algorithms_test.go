package circuits

import (
	"errors"
	"testing"

	"github.com/SUNET/vc/pkg/model"
	"github.com/SUNET/vc/pkg/nymauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// algEntry is entryFor with the two algorithms named.
func algEntry(t *testing.T, systemID, config, content, issuerAlg, deviceAlg string) model.NymAuthCircuit {
	t.Helper()
	entry := entryFor(t, systemID, config, content)
	entry.IssuerAlg = issuerAlg
	entry.DeviceAlg = deviceAlg
	return entry
}

// An allowlist written before these fields existed is a P-256
// allowlist, and keeps resolving as one.
func TestAllowlistReadsAbsentAlgorithmsAsTheDefault(t *testing.T) {
	list, err := NewAllowlist(model.NymAuthCircuits{Allow: []model.NymAuthCircuit{
		entryFor(t, nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC, "a circuit"),
	}})
	require.NoError(t, err)

	entry, err := list.Entry(nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC, nymauth.AlgES256)
	require.NoError(t, err)
	assert.Equal(t, nymauth.AlgES256, entry.IssuerAlg)
	assert.Equal(t, nymauth.AlgES256, entry.DeviceAlg)

	// And the default applies to the lookup too, so a caller that
	// names no algorithm still finds it.
	_, err = list.Entry(nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC, "")
	assert.NoError(t, err)

	// A build for the default reads without the pair in its name, so
	// a startup log is unchanged by this field existing.
	assert.Equal(t,
		[]string{nymauth.SystemLongfellowNymAuth + " " + nymauth.ConfigKnownOffenderMatchingSSC},
		list.Allowed())
}

// THE POINT OF THE FOUR-PART KEY: a P-256 and a P-384 build of one
// system and configuration are different artifacts and sit side by
// side, each reachable only by its own issuer algorithm.
func TestAllowlistHoldsBothCurvesForOneConfiguration(t *testing.T) {
	p256 := algEntry(t, nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC,
		"the P-256 circuit", nymauth.AlgES256, nymauth.AlgES256)
	p384 := algEntry(t, nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC,
		"the P-384 circuit", nymauth.AlgES384, nymauth.AlgES384)

	list, err := NewAllowlist(model.NymAuthCircuits{Allow: []model.NymAuthCircuit{p256, p384}})
	require.NoError(t, err)

	for _, tc := range []struct {
		alg  string
		want string
	}{
		{nymauth.AlgES256, p256.ArtifactSHA256},
		{nymauth.AlgES384, p384.ArtifactSHA256},
	} {
		entry, err := list.Entry(nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC, tc.alg)
		require.NoError(t, err, tc.alg)
		assert.Equal(t, tc.alg, entry.IssuerAlg)
		assert.Equal(t, tc.want, entry.SHA256,
			"%s must resolve to its OWN artifact, not to whichever was configured first", tc.alg)
	}

	// Neither hides the other in the startup log.
	assert.Len(t, list.Allowed(), 2)

	// A curve neither build implements is no circuit, not the first one.
	_, err = list.Entry(nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC, nymauth.AlgES512)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNoSuchCircuit))
}

// Two builds that differ only in the device algorithm could not be
// told apart by a presentation, because nothing in one names it.
//
// What keeps that from arising is the MIXED PAIR refusal, not the
// selector check: with issuer and device equal on every accepted
// entry, the three parts a presentation supplies fix the fourth. This
// pins that relationship, so the selector guard's unreachability stays
// a consequence of a stated rule rather than an accident - and so this
// test starts failing on the day mixed pairs become verifiable, which
// is when the guard is needed.
func TestMixedPairRefusalIsWhatKeepsSelectionUnambiguous(t *testing.T) {
	first := algEntry(t, nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingSSC,
		"one circuit", nymauth.AlgES256, nymauth.AlgES256)
	second := algEntry(t, nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingSSC,
		"another circuit", nymauth.AlgES256, nymauth.AlgES384)

	_, err := NewAllowlist(model.NymAuthCircuits{Allow: []model.NymAuthCircuit{first, second}})
	require.Error(t, err)
	assert.ErrorContains(t, err, "mixed algorithm pair",
		"the second entry is refused for being mixed, which is what makes the selector guard unreachable")

	// The invariant itself: no accepted entry has a device algorithm
	// its issuer algorithm does not already determine.
	list, err := NewAllowlist(model.NymAuthCircuits{Allow: []model.NymAuthCircuit{
		algEntry(t, nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingSSC,
			"the P-256 circuit", nymauth.AlgES256, nymauth.AlgES256),
		algEntry(t, nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingPSC,
			"the P-384 circuit", nymauth.AlgES384, nymauth.AlgES384),
	}})
	require.NoError(t, err)
	for key := range list.byKey {
		assert.Equal(t, key.issuerAlg, key.deviceAlg,
			"an entry whose algorithms differ would make %s ambiguous", key.selector())
	}
}

// An algorithm this build cannot verify with is refused where an
// operator can act on it - at startup, naming the entry - and not at
// the first presentation.
func TestAllowlistRefusesAnAlgorithmItCannotVerifyWith(t *testing.T) {
	for _, tc := range []struct {
		name               string
		issuer, device     string
		wantErrorSubstring string
	}{
		{"an identifier from no vocabulary", "P-384", nymauth.AlgES384, "not a signature algorithm"},
		{"a deprecated polymorphic name", "ES384", "ES384", "deprecated"},
		{"a mixed pair", nymauth.AlgES384, nymauth.AlgES256, "mixed algorithm pair"},
		{"a device algorithm alone", nymauth.AlgES256, "Ed25519", "not a signature algorithm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := algEntry(t, nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingSSC,
				"a circuit", tc.issuer, tc.device)
			_, err := NewAllowlist(model.NymAuthCircuits{Allow: []model.NymAuthCircuit{entry}})
			require.Error(t, err)
			assert.ErrorContains(t, err, "verifier.nym_auth.circuits.allow[0]")
			assert.ErrorContains(t, err, tc.wantErrorSubstring)
		})
	}
}

// An algorithm no entry could name is NOT "no such circuit": the
// allowlist was never consulted, and reporting it as a missing entry
// sends an operator looking through a configuration for a build that
// could not be written.
func TestLookupWithAnUnimplementableAlgorithmIsNotAMissingCircuit(t *testing.T) {
	list, err := NewAllowlist(model.NymAuthCircuits{Allow: []model.NymAuthCircuit{
		entryFor(t, nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC, "a circuit"),
	}})
	require.NoError(t, err)

	_, err = list.Entry(nymauth.SystemLongfellowNymAuth, nymauth.ConfigKnownOffenderMatchingSSC, "ES256")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoSuchCircuit))
	assert.ErrorContains(t, err, "deprecated")
}

// The artifact follows the same key the entry does, so a P-384 lookup
// cannot be served the P-256 build's bytes.
func TestArtifactFollowsTheIssuerAlgorithm(t *testing.T) {
	p256 := algEntry(t, nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingPSC,
		"the P-256 circuit", nymauth.AlgES256, nymauth.AlgES256)
	p384 := algEntry(t, nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingPSC,
		"the P-384 circuit", nymauth.AlgES384, nymauth.AlgES384)

	list, err := NewAllowlist(model.NymAuthCircuits{Allow: []model.NymAuthCircuit{p256, p384}})
	require.NoError(t, err)

	got256, err := list.Artifact(t.Context(), nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingPSC, nymauth.AlgES256)
	require.NoError(t, err)
	got384, err := list.Artifact(t.Context(), nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingPSC, nymauth.AlgES384)
	require.NoError(t, err)

	assert.Equal(t, "the P-256 circuit", string(got256))
	assert.Equal(t, "the P-384 circuit", string(got384))

	// And the cache keeps them apart on the second read.
	again, err := list.Artifact(t.Context(), nymauth.SystemVegaNymAuth, nymauth.ConfigKnownOffenderMatchingPSC, nymauth.AlgES384)
	require.NoError(t, err)
	assert.Equal(t, "the P-384 circuit", string(again))
}
