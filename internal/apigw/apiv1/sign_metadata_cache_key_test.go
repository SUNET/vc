package apiv1

import (
	"context"
	"testing"
	"time"

	apigwcache "github.com/SUNET/vc/internal/apigw/cache"
	"github.com/SUNET/vc/internal/gen/issuer/apiv1_issuer"
	pkgcache "github.com/SUNET/vc/pkg/cache"
	"github.com/SUNET/vc/pkg/logger"
	"github.com/SUNET/vc/pkg/model"
	"github.com/SUNET/vc/pkg/openid4vci"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// recordingSigner answers the SignMetadata RPC with the document it was asked
// to sign, so a test can read back which document a cached signature covers.
// Only SignMetadata is implemented: a nil-panic on anything else is a louder
// failure than a zero value.
type recordingSigner struct {
	apiv1_issuer.IssuerServiceClient
	signed []string
}

func (r *recordingSigner) SignMetadata(_ context.Context, req *apiv1_issuer.SignMetadataRequest, _ ...grpc.CallOption) (*apiv1_issuer.SignMetadataReply, error) {
	payload := string(req.GetMetadataJson())
	r.signed = append(r.signed, payload)
	return &apiv1_issuer.SignMetadataReply{SignedMetadata: "signature-of:" + payload}, nil
}

// cacheKeyTestClient builds a gateway with a real in-memory signed-metadata
// cache and a signer that reports what it signed.
func cacheKeyTestClient(t *testing.T, signer *recordingSigner) *Client {
	t.Helper()
	return &Client{
		log:          logger.NewSimple("test"),
		issuerClient: signer,
		cfg:          &model.Cfg{APIGW: &model.APIGW{}},
		cacheService: &apigwcache.Service{
			SignedMetadata: pkgcache.NewMemoryCache[string](time.Hour),
		},
	}
}

// TestGetOrSignMetadataBindsTheSignatureToItsDocument is the point of the
// cache key: the published document is not fixed for the lifetime of the
// process - credential_signing_alg_values_supported resolves from the
// issuer's key the first time its JWKS answers - and the unsigned document
// must never be served beside a signature over an earlier one.
func TestGetOrSignMetadataBindsTheSignatureToItsDocument(t *testing.T) {
	signer := &recordingSigner{}
	c := cacheKeyTestClient(t, signer)
	ctx := context.Background()

	fallback := &openid4vci.CredentialIssuerMetadataParameters{
		CredentialIssuer: "https://issuer.example.com",
		CredentialConfigurationsSupported: map[string]openid4vci.CredentialConfigurationsSupported{
			"pid": {Format: "dc+sd-jwt", CredentialSigningAlgValuesSupported: []any{"ES256", "ES384", "RS256"}},
		},
	}
	resolved := &openid4vci.CredentialIssuerMetadataParameters{
		CredentialIssuer: "https://issuer.example.com",
		CredentialConfigurationsSupported: map[string]openid4vci.CredentialConfigurationsSupported{
			"pid": {Format: "dc+sd-jwt", CredentialSigningAlgValuesSupported: []any{"ES384"}},
		},
	}

	// The JWKS lookup has not answered yet, so the configured fallback list
	// is what gets published, and signed.
	first, err := c.getOrSignMetadata(ctx, signedMetadataKeyVCI, fallback, "vci-issuer", fallback.CredentialIssuer)
	require.NoError(t, err)
	assert.Contains(t, first, `"ES256","ES384","RS256"`, "the signature covers the document that was published")

	// Same document again: served from cache, not signed a second time.
	again, err := c.getOrSignMetadata(ctx, signedMetadataKeyVCI, fallback, "vci-issuer", fallback.CredentialIssuer)
	require.NoError(t, err)
	assert.Equal(t, first, again)
	assert.Len(t, signer.signed, 1, "an unchanged document is signed once and then read from cache")

	// The JWKS lookup now answers and the published list narrows. The
	// signature served has to narrow with it.
	second, err := c.getOrSignMetadata(ctx, signedMetadataKeyVCI, resolved, "vci-issuer", resolved.CredentialIssuer)
	require.NoError(t, err)
	assert.Len(t, signer.signed, 2, "a changed document is signed again instead of reading the previous signature")
	assert.Contains(t, second, `"ES384"`)
	assert.NotContains(t, second, `"RS256"`,
		"the signed copy states the algorithms the unsigned document states, not the ones it stated before the key resolved")

	// And the earlier document still reads its own signature back.
	back, err := c.getOrSignMetadata(ctx, signedMetadataKeyVCI, fallback, "vci-issuer", fallback.CredentialIssuer)
	require.NoError(t, err)
	assert.Equal(t, first, back)
	assert.Len(t, signer.signed, 2)
}

// TestSignedMetadataCacheKeySeparatesTheTwoDocuments keeps the VCI and OAuth2
// documents on separate keys, which the shared prefix would collapse if the
// digest replaced it rather than following it.
func TestSignedMetadataCacheKeySeparatesTheTwoDocuments(t *testing.T) {
	same := map[string]string{"issuer": "https://issuer.example.com"}
	assert.NotEqual(t,
		signedMetadataCacheKey(signedMetadataKeyVCI, same),
		signedMetadataCacheKey(signedMetadataKeyOAuth2, same),
		"two documents that happen to be identical are still cached apart")
	assert.Equal(t,
		signedMetadataCacheKey(signedMetadataKeyVCI, same),
		signedMetadataCacheKey(signedMetadataKeyVCI, map[string]string{"issuer": "https://issuer.example.com"}),
		"an unchanged document lands on the same key, so the cache is a cache")
}
