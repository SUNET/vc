package openid4vp

import (
	"testing"

	"github.com/go-playground/validator/v10"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientMetadataAuthorizationSignedResponseALG checks which JARM
// signing algorithms a Verifier may ask for in client_metadata.
//
// The validate tag is the only place this is decided, and a tag that
// omits an algorithm rejects the whole request object rather than falling
// back - so a Verifier holding an ES384 key could not state what it signs
// with. Validated here through go-playground/validator, which is what
// reads the tag in production; pkg/helpers cannot be imported from this
// package's tests because pkg/model, which it needs, imports this one.
func TestClientMetadataAuthorizationSignedResponseALG(t *testing.T) {
	v := validator.New(validator.WithRequiredStructEnabled())

	for _, alg := range []string{"RS256", "ES256", "ES384", "PS256", "EdDSA"} {
		t.Run("accepts "+alg, func(t *testing.T) {
			require.NoError(t, v.Struct(ClientMetadata{AuthorizationSignedResponseALG: alg}))
		})
	}

	for _, alg := range []string{"HS256", "none", "ES999"} {
		t.Run("refuses "+alg, func(t *testing.T) {
			assert.Error(t, v.Struct(ClientMetadata{AuthorizationSignedResponseALG: alg}),
				"a symmetric or unknown alg must not pass; oneof is the only gate")
		})
	}

	t.Run("accepts absent", func(t *testing.T) {
		require.NoError(t, v.Struct(ClientMetadata{}))
	})
}
