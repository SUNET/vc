package apiv1

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SUNET/vc/internal/gen/issuer/apiv1_issuer"
	"github.com/SUNET/vc/pkg/logger"
	"github.com/SUNET/vc/pkg/mdoc"
	"github.com/SUNET/vc/pkg/model"
	"github.com/SUNET/vc/pkg/openid4vci"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// jwksIssuerClient answers the JWKS RPC and counts the calls, so a test can
// tell a cached answer from a fresh lookup. Only JWKS is implemented: a
// nil-panic on anything else is a louder failure than a zero value.
type jwksIssuerClient struct {
	apiv1_issuer.IssuerServiceClient
	algs  []string
	err   error
	calls int
}

func (j *jwksIssuerClient) JWKS(_ context.Context, _ *apiv1_issuer.Empty, _ ...grpc.CallOption) (*apiv1_issuer.JwksReply, error) {
	j.calls++
	if j.err != nil {
		return nil, j.err
	}
	keys := make([]*apiv1_issuer.Jwk, 0, len(j.algs))
	for _, alg := range j.algs {
		keys = append(keys, &apiv1_issuer.Jwk{Alg: alg, Kty: "EC", Crv: "P-384"})
	}
	return &apiv1_issuer.JwksReply{Jwks: &apiv1_issuer.Keys{Keys: keys}}, nil
}

// signingAlgTestClient builds a gateway whose published metadata carries one
// dc+sd-jwt and one mso_mdoc scope, both with the fixed default list the
// configuration path produces.
func signingAlgTestClient(t *testing.T, issuer apiv1_issuer.IssuerServiceClient, configured []string) *Client {
	t.Helper()
	return &Client{
		log:          logger.NewSimple("test"),
		issuerClient: issuer,
		cfg: &model.Cfg{
			APIGW: &model.APIGW{
				IssuerMetadata: model.IssuerMetadata{
					CredentialSigningAlgValuesSupported: configured,
				},
			},
		},
		issuerMetadata: &openid4vci.CredentialIssuerMetadataParameters{
			CredentialIssuer: "https://issuer.example.com",
			CredentialConfigurationsSupported: map[string]openid4vci.CredentialConfigurationsSupported{
				"pid": {Format: "dc+sd-jwt", CredentialSigningAlgValuesSupported: []any{"ES256", "ES384", "RS256"}},
				"mdl": {Format: "mso_mdoc", CredentialSigningAlgValuesSupported: []any{mdoc.AlgorithmES256, mdoc.AlgorithmES384}},
			},
		},
	}
}

// TestIssuerMetadataForPublication_ResolvesFromIssuerKey is the point of the
// change: a deployment that configures no algorithms publishes what its
// issuer's key can actually produce, in each format's own identifier space.
func TestIssuerMetadataForPublication_ResolvesFromIssuerKey(t *testing.T) {
	issuer := &jwksIssuerClient{algs: []string{"ES384"}}
	c := signingAlgTestClient(t, issuer, nil)

	published := c.issuerMetadataForPublication(context.Background())
	require.NotNil(t, published)

	assert.Equal(t, []any{"ES384"},
		published.CredentialConfigurationsSupported["pid"].CredentialSigningAlgValuesSupported,
		"a JWT-based scope publishes the JOSE name the issuer's key signs with")
	assert.Equal(t, []any{mdoc.AlgorithmES384},
		published.CredentialConfigurationsSupported["mdl"].CredentialSigningAlgValuesSupported,
		"an mso_mdoc scope publishes the same key's COSE identifier")

	assert.Equal(t, []any{"ES256", "ES384", "RS256"},
		c.issuerMetadata.CredentialConfigurationsSupported["pid"].CredentialSigningAlgValuesSupported,
		"the shared document handlers read concurrently must not be mutated")
}

// TestIssuerMetadataForPublication_ConfiguredListWins keeps the operator in
// charge: a deployment rotating onto a second curve advertises both keys
// before it switches, which one key's JWKS cannot express.
func TestIssuerMetadataForPublication_ConfiguredListWins(t *testing.T) {
	issuer := &jwksIssuerClient{algs: []string{"ES384"}}
	c := signingAlgTestClient(t, issuer, []string{"ES256", "ES384"})

	published := c.issuerMetadataForPublication(context.Background())
	require.NotNil(t, published)

	assert.Same(t, c.issuerMetadata, published)
	assert.Zero(t, issuer.calls, "an operator who stated the list is not asked for another answer")
}

// TestIssuerMetadataForPublication_IssuerUnreachable is why this resolves on
// demand rather than at startup: the gateway has to serve metadata when the
// issuer is down, and the fixed default is what it served before.
func TestIssuerMetadataForPublication_IssuerUnreachable(t *testing.T) {
	issuer := &jwksIssuerClient{err: errors.New("connection refused")}
	c := signingAlgTestClient(t, issuer, nil)

	published := c.issuerMetadataForPublication(context.Background())
	require.NotNil(t, published)
	assert.Equal(t, []any{"ES256", "ES384", "RS256"},
		published.CredentialConfigurationsSupported["pid"].CredentialSigningAlgValuesSupported)
}

// TestIssuerMetadataForPublication_RetriesAfterFailure covers a gateway that
// started before its issuer: a failure must not be cached, or it would
// publish the guessed list until the next restart.
func TestIssuerMetadataForPublication_RetriesAfterFailure(t *testing.T) {
	issuer := &jwksIssuerClient{err: errors.New("connection refused")}
	c := signingAlgTestClient(t, issuer, nil)

	c.issuerMetadataForPublication(context.Background())
	require.Equal(t, 1, issuer.calls)

	issuer.err = nil
	issuer.algs = []string{"ES384"}
	published := c.issuerMetadataForPublication(context.Background())
	require.Equal(t, 2, issuer.calls)
	assert.Equal(t, []any{"ES384"},
		published.CredentialConfigurationsSupported["pid"].CredentialSigningAlgValuesSupported)
}

// TestIssuerMetadataForPublication_CachesSuccess keeps the lookup off the
// request path once it has an answer.
func TestIssuerMetadataForPublication_CachesSuccess(t *testing.T) {
	issuer := &jwksIssuerClient{algs: []string{"ES384"}}
	c := signingAlgTestClient(t, issuer, nil)

	c.issuerMetadataForPublication(context.Background())
	c.issuerMetadataForPublication(context.Background())
	assert.Equal(t, 1, issuer.calls)

	// Past the TTL the answer is resolved again, so a key rotation reaches
	// the published metadata without a restart.
	c.credentialSigningAlgs.mu.Lock()
	c.credentialSigningAlgs.resolved = time.Now().Add(-credentialSigningAlgTTL - time.Minute)
	c.credentialSigningAlgs.mu.Unlock()

	c.issuerMetadataForPublication(context.Background())
	assert.Equal(t, 2, issuer.calls)
}

// TestIssuerMetadataForPublication_JWKSWithoutAlg refuses to guess. createJWK
// sets `alg` from the signer, so a key without one is the issuer saying
// something this does not model - and inferring an algorithm from the curve
// would publish a claim nobody made.
func TestIssuerMetadataForPublication_JWKSWithoutAlg(t *testing.T) {
	issuer := &jwksIssuerClient{algs: []string{""}}
	c := signingAlgTestClient(t, issuer, nil)

	published := c.issuerMetadataForPublication(context.Background())
	require.NotNil(t, published)
	assert.Equal(t, []any{"ES256", "ES384", "RS256"},
		published.CredentialConfigurationsSupported["pid"].CredentialSigningAlgValuesSupported)
}

// TestIssuerMetadataForPublication_LeavesJWPAlone is the one format whose
// credentials the issuer's signing key does not sign: a "jwp" credential is
// signed with the deployment's BBS key, which is configured separately and
// is not in the issuer's JWKS.
func TestIssuerMetadataForPublication_LeavesJWPAlone(t *testing.T) {
	issuer := &jwksIssuerClient{algs: []string{"ES384"}}
	c := signingAlgTestClient(t, issuer, nil)
	c.issuerMetadata.CredentialConfigurationsSupported["bbs"] = openid4vci.CredentialConfigurationsSupported{
		Format:                              "jwp",
		CredentialSigningAlgValuesSupported: []any{"ES256"},
	}

	published := c.issuerMetadataForPublication(context.Background())
	require.NotNil(t, published)

	assert.Nil(t, published.CredentialConfigurationsSupported["bbs"].CredentialSigningAlgValuesSupported,
		"a jwp scope states no credential_signing_alg_values_supported rather than the issuer key's algorithm")
	assert.Equal(t, []any{"ES384"},
		published.CredentialConfigurationsSupported["pid"].CredentialSigningAlgValuesSupported,
		"the JWS-based scopes still resolve")
}

// TestDeviceAuthAlgValuesDoNotFollowTheIssuerKey is the second half of the
// same mistake: deviceauth_alg_values is what this verifier accepts from a
// device, and an issuer on P-384 still receives mdocs from ES256 hardware
// keys.
func TestDeviceAuthAlgValuesDoNotFollowTheIssuerKey(t *testing.T) {
	issuer := &jwksIssuerClient{algs: []string{"ES384"}}
	c := signingAlgTestClient(t, issuer, nil)

	published := c.issuerMetadataForPublication(context.Background())
	require.NotNil(t, published)

	formats := deriveVPFormatsFromMetadata(published)
	require.NotNil(t, formats.MsoMdoc)

	assert.Equal(t, []int{int(mdoc.AlgorithmES384)}, formats.MsoMdoc.IssuerAuthAlgValues,
		"issuerauth_alg_values is the issuer's own key")
	assert.Contains(t, formats.MsoMdoc.DeviceAuthAlgValues, int(mdoc.AlgorithmES256),
		"a P-384 issuer still accepts a device holding an ES256 key")
	assert.Contains(t, formats.MsoMdoc.DeviceAuthAlgValues, int(mdoc.AlgorithmES384))
}

// blockingJWKSClient holds every JWKS call open until the test releases it,
// so a cold cache stays cold while more callers arrive. Only JWKS is
// implemented: a nil-panic on anything else is a louder failure than a zero
// value.
type blockingJWKSClient struct {
	apiv1_issuer.IssuerServiceClient
	calls       atomic.Int64
	entered     chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
}

// releaseAll lets every held call return. Safe to call twice, so a test can
// release at the point it means to and still clean up if it failed first.
func (b *blockingJWKSClient) releaseAll() {
	b.releaseOnce.Do(func() { close(b.release) })
}

func (b *blockingJWKSClient) JWKS(_ context.Context, _ *apiv1_issuer.Empty, _ ...grpc.CallOption) (*apiv1_issuer.JwksReply, error) {
	b.calls.Add(1)
	b.entered <- struct{}{}
	<-b.release
	return &apiv1_issuer.JwksReply{Jwks: &apiv1_issuer.Keys{
		Keys: []*apiv1_issuer.Jwk{{Alg: "ES384", Kty: "EC", Crv: "P-384"}},
	}}, nil
}

// TestCredentialSigningAlgsFromIssuer_OneLookupPerBurst is what a restart
// looks like: the cache is cold, and every metadata request in flight wants
// the same answer. They share one JWKS call rather than each making their
// own.
func TestCredentialSigningAlgsFromIssuer_OneLookupPerBurst(t *testing.T) {
	issuer := &blockingJWKSClient{
		entered: make(chan struct{}, 16),
		release: make(chan struct{}),
	}
	c := signingAlgTestClient(t, issuer, nil)

	const callers = 10
	answers := make(chan []string, callers)
	for range callers {
		go func() { answers <- c.credentialSigningAlgsFromIssuer(context.Background()) }()
	}

	// One caller is inside the RPC, so the cache cannot have been filled
	// yet; any caller that has not coalesced is about to call too.
	<-issuer.entered
	issuer.releaseAll()

	for range callers {
		assert.Equal(t, []string{"ES384"}, <-answers, "every caller gets the resolved algorithm")
	}
	assert.Equal(t, int64(1), issuer.calls.Load(), "a burst of metadata requests is one JWKS call at the issuer")
}

// TestCredentialSigningAlgsFromIssuer_CallerCanGiveUp keeps the wait the
// caller's own: a request whose context is gone stops waiting and publishes
// the configured default, without taking the shared lookup down with it.
func TestCredentialSigningAlgsFromIssuer_CallerCanGiveUp(t *testing.T) {
	issuer := &blockingJWKSClient{
		entered: make(chan struct{}, 16),
		release: make(chan struct{}),
	}
	c := signingAlgTestClient(t, issuer, nil)

	t.Cleanup(issuer.releaseAll)

	ctx, cancel := context.WithCancel(context.Background())
	gaveUp := make(chan []string, 1)
	go func() { gaveUp <- c.credentialSigningAlgsFromIssuer(ctx) }()

	<-issuer.entered
	cancel()
	select {
	case got := <-gaveUp:
		assert.Nil(t, got, "a caller that gave up publishes the configured default")
	case <-time.After(2 * time.Second):
		t.Fatal("a caller whose context is gone kept waiting for the JWKS lookup")
	}

	// The lookup it started was not cancelled with it: it finishes and
	// fills the cache, so the next caller reads the resolved answer.
	issuer.releaseAll()
	assert.Eventually(t, func() bool {
		algs, ok := c.credentialSigningAlgs.fresh()
		return ok && len(algs) == 1 && algs[0] == "ES384"
	}, 2*time.Second, 10*time.Millisecond, "the shared lookup survived the caller that started it")
	assert.Equal(t, int64(1), issuer.calls.Load())
}
