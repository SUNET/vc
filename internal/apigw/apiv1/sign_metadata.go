package apiv1

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/SUNET/vc/internal/gen/issuer/apiv1_issuer"
)

const (
	// Cache key prefixes for signed metadata. The key a document is actually
	// stored under is this prefix and a digest of the document - see
	// signedMetadataCacheKey.
	signedMetadataKeyVCI    = "vci"
	signedMetadataKeyOAuth2 = "oauth2"

	// signedMetadataRefreshInterval is how often the background ticker refreshes.
	// Slightly shorter than the 1-hour cache TTL to ensure continuity.
	signedMetadataRefreshInterval = 55 * time.Minute

	// signedMetadataDocCount is the number of signed metadata documents the
	// refresher maintains (VCI + OAuth2). The startup loop keeps retrying until
	// all of them are cached.
	signedMetadataDocCount = 2

	// Exponential backoff parameters for the startup retry loop.
	signedMetadataInitialBackoff = 5 * time.Second
	signedMetadataMaxBackoff     = 5 * time.Minute
	signedMetadataMaxRetryWindow = 30 * time.Minute
)

// signMetadataViaIssuer delegates metadata signing to the issuer service via gRPC.
// The issuer signs with its own key (the key advertised in /jwks), ensuring that
// wallets can verify signed_metadata by looking up the kid in the JWKS endpoint.
func (c *Client) signMetadataViaIssuer(ctx context.Context, metadata any, metadataType string, issuer string) (string, error) {
	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return "", fmt.Errorf("failed to marshal metadata: %w", err)
	}

	// Guard against a stuck issuer gRPC call; each call gets its own 30s budget.
	grpcCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	reply, err := c.issuerClient.SignMetadata(grpcCtx, &apiv1_issuer.SignMetadataRequest{
		MetadataJson: metadataJSON,
		MetadataType: metadataType,
		Iss:          issuer,
		Sub:          issuer,
	})
	if err != nil {
		return "", fmt.Errorf("failed to sign metadata via issuer: %w", err)
	}

	return reply.GetSignedMetadata(), nil
}

// signedMetadataCacheKey binds a cached signature to the exact document it
// attests, so a signed copy of an earlier document is never served beside a
// newer unsigned one. The published VCI document is not fixed for the
// lifetime of the process: where the deployment states no
// credential_signing_alg_values_supported, the algorithms resolve from the
// issuer's own key the first time its JWKS answers, and a deployment that
// rotates that key resolves them again - see credential_signing_algs.go. A
// document that changes lands on a new key, which misses and is signed on
// the spot, instead of reading the previous document's signature.
//
// A document that fails to marshal is signed under the bare prefix; the
// signing call marshals it too and reports the error from there.
func signedMetadataCacheKey(prefix string, metadata any) string {
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return prefix
	}
	digest := sha256.Sum256(encoded)
	return prefix + ":" + hex.EncodeToString(digest[:])
}

// getOrSignMetadata returns cached signed metadata on hit, or signs via the
// issuer gRPC on cache miss and stores the result. Freshness is provided by
// the background ticker (StartSignedMetadataRefresher), not by this function.
func (c *Client) getOrSignMetadata(ctx context.Context, keyPrefix string, metadata any, typ string, issuer string) (string, error) {
	cacheKey := signedMetadataCacheKey(keyPrefix, metadata)

	// Try cache first
	if cached, ok := c.cacheService.SignedMetadata.Get(ctx, cacheKey); ok {
		return cached, nil
	}

	// Cache miss — sign via issuer
	signed, err := c.signMetadataViaIssuer(ctx, metadata, typ, issuer)
	if err != nil {
		return "", err
	}

	// Atomic write: in HA, only the first node to set wins.
	// If another node already cached it, that's fine — we use our freshly
	// signed copy for this response and the cached one will be used next time.
	if _, err := c.cacheService.SignedMetadata.SetNX(ctx, cacheKey, signed); err != nil {
		c.log.Error(err, "failed to cache signed metadata", "key", cacheKey)
	}

	return signed, nil
}

// StartSignedMetadataRefresher starts a background goroutine that keeps
// signed metadata warm in the cache. On startup it retries with exponential
// backoff (5s initial, doubling up to 5m cap, 30m maximum retry window) until
// all metadata documents are cached, then switches to 55-minute steady-state
// refreshes. Note: each attempt calls refreshSignedMetadata which makes two
// gRPC calls (VCI + OAuth2), each with a 30-second timeout, so a single retry
// iteration can take over 60 seconds when the issuer is unresponsive.
func (c *Client) StartSignedMetadataRefresher(ctx context.Context) {
	go func() {
		// Retry loop: keep going until the cache is actually warm. We gate on the
		// number of documents cached rather than issuerReachable, because the issuer
		// can be reachable yet still fail to sign (e.g. rate-limit or validation
		// errors, which are not gRPC UNAVAILABLE). Breaking on reachability alone
		// could leave the cache empty until the first 55-minute tick.
		//
		// Uses exponential backoff (5s → 5m cap) with a maximum retry window to
		// avoid sustained load and log spam when the issuer has a persistent
		// application-level error.
		backoff := signedMetadataInitialBackoff
		startTime := time.Now()
		for {
			if c.refreshSignedMetadata(ctx) == signedMetadataDocCount {
				break
			}
			if time.Since(startTime) >= signedMetadataMaxRetryWindow {
				c.log.Error(nil, "signed metadata startup retries exhausted; falling back to steady-state refresh interval",
					"retryWindow", signedMetadataMaxRetryWindow)
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			// Exponential backoff: double each iteration, capped at max.
			backoff *= 2
			if backoff > signedMetadataMaxBackoff {
				backoff = signedMetadataMaxBackoff
			}
		}

		// Steady-state: refresh every 55 minutes.
		ticker := time.NewTicker(signedMetadataRefreshInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.refreshSignedMetadata(ctx)
			}
		}
	}()

	c.log.Info("signed metadata refresher started")
}

// refreshSignedMetadata fetches fresh signed metadata from the issuer and
// updates the cache. Each gRPC call has its own 30s timeout (in signMetadataViaIssuer).
// In HA mode, multiple nodes may race — each signs and writes with Set (last writer
// wins). This is acceptable because all nodes sign identical metadata with the same
// key, so any value is equally valid.
//
// It returns the number of metadata documents successfully signed and cached during
// this invocation (0..signedMetadataDocCount), so the startup loop can keep retrying
// until the cache is warm.
func (c *Client) refreshSignedMetadata(ctx context.Context) (cached int) {
	var unreachable bool

	// Refresh VCI metadata. The published document, so the signed copy and
	// the unsigned one state the same algorithms - see
	// credential_signing_algs.go.
	published := c.issuerMetadataForPublication(ctx)
	vci, err := c.signMetadataViaIssuer(ctx, published, "vci-issuer", published.CredentialIssuer)
	if err != nil {
		if isGRPCUnavailable(err) {
			unreachable = true
			c.log.Debug("failed to refresh VCI signed metadata", "error", err)
		} else {
			c.log.Error(err, "failed to refresh VCI signed metadata")
		}
	} else {
		c.cacheService.SignedMetadata.Set(ctx, signedMetadataCacheKey(signedMetadataKeyVCI, published), vci)
		cached++
	}

	// Refresh OAuth2 metadata
	oauth2Signed, err := c.signMetadataViaIssuer(ctx, c.oauth2Metadata, "oauth2-authorization-server", c.oauth2Metadata.Issuer)
	if err != nil {
		if isGRPCUnavailable(err) {
			unreachable = true
			c.log.Debug("failed to refresh OAuth2 signed metadata", "error", err)
		} else {
			c.log.Error(err, "failed to refresh OAuth2 signed metadata")
		}
	} else {
		c.cacheService.SignedMetadata.Set(ctx, signedMetadataCacheKey(signedMetadataKeyOAuth2, c.oauth2Metadata), oauth2Signed)
		cached++
	}

	// Log state transitions at Info level so operators notice when the issuer
	// becomes reachable or goes away. Only gRPC UNAVAILABLE (transport-level
	// failures) flips the reachability flag; application-level errors (e.g.
	// invalid metadata, signing failures) are logged above but do not affect
	// the reachability state.
	wasReachable := c.issuerReachable.Load()
	if !unreachable && !wasReachable {
		c.issuerReachable.Store(true)
		if cached > 0 {
			c.log.Info("issuer signing service is now reachable, signed metadata cached", "cached", cached)
		} else {
			c.log.Info("issuer signing service is now reachable, but no metadata was cached (check application errors above)")
		}
	} else if unreachable && wasReachable {
		c.log.Info("issuer signing service became unreachable")
		c.issuerReachable.Store(false)
	}

	return cached
}

// isGRPCUnavailable reports whether err is a gRPC UNAVAILABLE error,
// indicating a transport-level connectivity failure.
// It unwraps the error chain so it works even when the gRPC status has
// been wrapped with fmt.Errorf.
func isGRPCUnavailable(err error) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if s, ok := status.FromError(e); ok {
			return s.Code() == codes.Unavailable
		}
	}
	return false
}
