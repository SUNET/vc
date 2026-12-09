package model

import (
	"testing"

	"github.com/creasty/defaults"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAllowedSigningAlgsDefaultMatchesTheTag holds the two statements of
// the allowed_signing_algs default together.
//
// There are two because a struct tag cannot reference a variable:
// creasty/defaults applies the tag on config load, and
// newJWTBearerValidator falls back to the variable for a config value
// that never took that path. If they drift, which registration tokens a
// deployment accepts starts depending on how its configuration was
// assembled - and nothing else would notice.
func TestAllowedSigningAlgsDefaultMatchesTheTag(t *testing.T) {
	cfg := DynamicRegistrationJWTAuthConfig{}
	require.NoError(t, defaults.Set(&cfg))

	assert.Equal(t, DefaultRegistrationTokenSigningAlgs, cfg.AllowedSigningAlgs,
		"the allowed_signing_algs struct-tag default and DefaultRegistrationTokenSigningAlgs must state the same set")
	assert.Contains(t, cfg.AllowedSigningAlgs, "ES384",
		"an authorization server signing registration tokens with an ES384 key cannot be used by a deployment that configures nothing")
	for _, alg := range cfg.AllowedSigningAlgs {
		assert.NotContains(t, []string{"HS256", "HS384", "HS512", "none"}, alg,
			"the default must stay asymmetric: the key set behind jwks_uri is published")
	}
}
