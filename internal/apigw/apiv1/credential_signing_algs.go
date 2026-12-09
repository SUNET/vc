package apiv1

import (
	"context"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/SUNET/vc/internal/gen/issuer/apiv1_issuer"
	"github.com/SUNET/vc/pkg/model"
	"github.com/SUNET/vc/pkg/openid4vci"
)

// credential_signing_alg_values_supported is a statement about the key the
// issuer signs credentials with, and that key fixes the algorithm: a P-256
// key signs ES256 and nothing else, a P-384 key ES384. A deployment that
// configures no list should therefore publish what its issuer can actually
// do, rather than the fixed guess this gateway used to emit for every
// deployment alike.
//
// The gateway does not hold that key - the issuer service does - so the
// value is read from the issuer's own JWKS, where createJWK publishes the
// signer's algorithm as the key's `alg`.
//
// Resolved on demand rather than at startup. The gateway has to come up
// when the issuer is down, and this is the same dependency signed_metadata
// is already allowed to be missing for: until the first successful
// resolution the configured-or-default list stands, which is what this
// published before. An operator's own
// issuer_metadata.credential_signing_alg_values_supported always wins and
// suppresses the lookup entirely.
const (
	// credentialSigningAlgTTL is how long a resolved algorithm is reused.
	//
	// Matched to signedMetadataRefreshInterval so the unsigned document and
	// the signed one are built from the same answer for the same window; a
	// shorter TTL here would let the two disagree between refreshes.
	credentialSigningAlgTTL = signedMetadataRefreshInterval

	// credentialSigningAlgTimeout bounds the JWKS call. It can land on a
	// metadata request, so it is short: the fallback is the list this
	// already publishes, not an error.
	credentialSigningAlgTimeout = 5 * time.Second
)

// credentialSigningAlgCache holds the last successful resolution.
//
// Negative results are not cached: a failure means the issuer was
// unreachable, and retrying on the next metadata request is how a gateway
// that started before its issuer converges without a restart.
type credentialSigningAlgCache struct {
	mu       sync.Mutex
	algs     []string
	resolved time.Time

	// group gives concurrent callers one JWKS lookup between them. The
	// cache is cold for as long as the first lookup is in flight, so
	// without this a burst of metadata requests - which is what a restart
	// or a TTL expiry produces - becomes the same burst of RPCs at the
	// issuer.
	group singleflight.Group
}

// credentialSigningAlgGroupKey names the single resolution this cache
// shares. There is one per Client, so one key.
const credentialSigningAlgGroupKey = "jwks"

// fresh returns the cached algorithms while they are inside the TTL.
func (cache *credentialSigningAlgCache) fresh() ([]string, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if len(cache.algs) > 0 && time.Since(cache.resolved) < credentialSigningAlgTTL {
		return cache.algs, true
	}
	return nil, false
}

func (c *Client) credentialSigningAlgsFromIssuer(ctx context.Context) []string {
	cache := &c.credentialSigningAlgs

	if algs, ok := cache.fresh(); ok {
		return algs
	}

	// The lookup outlives the request that started it, so a caller giving
	// up does not cancel the answer every other caller is waiting for. Its
	// own deadline is credentialSigningAlgTimeout, set below.
	shared := cache.group.DoChan(credentialSigningAlgGroupKey, func() (any, error) {
		return c.resolveCredentialSigningAlgs(context.WithoutCancel(ctx)), nil
	})

	select {
	case <-ctx.Done():
		// This request is gone; the shared lookup carries on for the
		// others, and its result reaches the cache. Publishing the
		// configured default here is what a failed lookup does too.
		return nil
	case result := <-shared:
		algs, _ := result.Val.([]string)
		return algs
	}
}

// resolveCredentialSigningAlgs reads the issuer's JWKS and, on success,
// stores what it found. It is what the singleflight group runs, so exactly
// one call to it is in flight at a time.
func (c *Client) resolveCredentialSigningAlgs(ctx context.Context) []string {
	cache := &c.credentialSigningAlgs

	grpcCtx, cancel := context.WithTimeout(ctx, credentialSigningAlgTimeout)
	defer cancel()

	reply, err := c.issuerClient.JWKS(grpcCtx, &apiv1_issuer.Empty{})
	if err != nil {
		c.log.Debug("could not resolve the credential signing algorithm from the issuer; publishing the configured default", "error", err)
		return nil
	}

	var algs []string
	for _, key := range reply.GetJwks().GetKeys() {
		alg := key.GetAlg()
		if alg == "" {
			// A key whose algorithm the issuer did not state is not
			// something to infer from its curve here: createJWK sets
			// `alg` from the signer, so an empty one means the issuer
			// is telling us something this does not model.
			continue
		}
		if !slices.Contains(algs, alg) {
			algs = append(algs, alg)
		}
	}
	if len(algs) == 0 {
		c.log.Debug("the issuer's JWKS states no signing algorithm; publishing the configured default")
		return nil
	}

	cache.mu.Lock()
	cache.algs = algs
	cache.resolved = time.Now()
	cache.mu.Unlock()

	return algs
}

// issuerMetadataForPublication is the Credential Issuer Metadata this
// gateway publishes: c.issuerMetadata with
// credential_signing_alg_values_supported resolved from the issuer's key
// where the deployment stated none.
//
// Both the unsigned document and the one handed to the issuer for
// signed_metadata go through here, so the two cannot state different
// algorithms.
//
// It never mutates c.issuerMetadata, which handlers read concurrently: a
// resolution produces a new document with a new configurations map.
func (c *Client) issuerMetadataForPublication(ctx context.Context) *openid4vci.CredentialIssuerMetadataParameters {
	if c.issuerMetadata == nil {
		return nil
	}
	// An operator who named the algorithms has said what this issuer
	// supports, which may legitimately exceed one key - a deployment
	// rotating onto a second curve advertises both before it switches.
	if len(c.cfg.APIGW.IssuerMetadata.CredentialSigningAlgValuesSupported) > 0 {
		return c.issuerMetadata
	}

	algs := c.credentialSigningAlgsFromIssuer(ctx)
	if len(algs) == 0 {
		return c.issuerMetadata
	}

	resolved := *c.issuerMetadata
	configs := make(map[string]openid4vci.CredentialConfigurationsSupported, len(c.issuerMetadata.CredentialConfigurationsSupported))
	for scope, config := range c.issuerMetadata.CredentialConfigurationsSupported {
		config.CredentialSigningAlgValuesSupported = model.CredentialSigningAlgValues(config.Format, algs)
		configs[scope] = config
	}
	resolved.CredentialConfigurationsSupported = configs

	return &resolved
}
