package apiv1

import (
	"encoding/json"
	"math"
	"sort"

	"github.com/SUNET/vc/pkg/mdoc"
	"github.com/SUNET/vc/pkg/openid4vci"
	"github.com/SUNET/vc/pkg/openid4vp"
)

// deriveVPFormatsFromMetadata derives VP formats configuration from issuer metadata.
// This extracts format and algorithm information from CredentialConfigurationsSupported
// to build the VP formats structure needed for OpenID4VP authorization requests.
func deriveVPFormatsFromMetadata(metadata *openid4vci.CredentialIssuerMetadataParameters) *openid4vp.VPFormatsSupported {
	result := &openid4vp.VPFormatsSupported{}

	if metadata == nil || metadata.CredentialConfigurationsSupported == nil {
		return result
	}

	// Track which formats we've seen to aggregate algorithms
	sdjwtAlgs := make(map[string]bool)
	kbjwtAlgs := make(map[string]bool)
	mdocAlgs := make(map[int]bool)

	// Iterate through all credential configurations
	for _, config := range metadata.CredentialConfigurationsSupported {
		format := config.Format
		if format == "" {
			continue
		}

		// Handle SD-JWT formats (dc+sd-jwt, vc+sd-jwt)
		if format == "dc+sd-jwt" || format == "vc+sd-jwt" {
			// SD-JWT signing algorithms
			for _, alg := range config.CredentialSigningAlgValuesSupported {
				if algStr, ok := alg.(string); ok {
					sdjwtAlgs[algStr] = true
				}
			}

			// Key binding algorithms (from proof_types_supported)
			if jwtProof, ok := config.ProofTypesSupported["jwt"]; ok {
				for _, alg := range jwtProof.ProofSigningAlgValuesSupported {
					kbjwtAlgs[alg] = true
				}
			}
		}

		// Handle mso_mdoc format
		if format == "mso_mdoc" {
			// mso_mdoc uses integer COSE algorithm identifiers
			for _, alg := range config.CredentialSigningAlgValuesSupported {
				// COSE identifiers are integers (e.g., -7 for ES256).
				// Handle common numeric types that may appear depending
				// on the deserialization source (JSON, YAML, typed structs).
				if v, ok := toCOSEAlgID(alg); ok {
					mdocAlgs[v] = true
				}
			}
		}
	}

	// Build SD-JWT format if we found any algorithms
	if len(sdjwtAlgs) > 0 || len(kbjwtAlgs) > 0 {
		result.SDJWT = &openid4vp.SDJWTVCFormat{}
		if len(sdjwtAlgs) > 0 {
			result.SDJWT.SDJWTAlgValues = make([]string, 0, len(sdjwtAlgs))
			for alg := range sdjwtAlgs {
				result.SDJWT.SDJWTAlgValues = append(result.SDJWT.SDJWTAlgValues, alg)
			}
			sort.Strings(result.SDJWT.SDJWTAlgValues)
		}
		if len(kbjwtAlgs) > 0 {
			result.SDJWT.KBJWTAlgValues = make([]string, 0, len(kbjwtAlgs))
			for alg := range kbjwtAlgs {
				result.SDJWT.KBJWTAlgValues = append(result.SDJWT.KBJWTAlgValues, alg)
			}
			sort.Strings(result.SDJWT.KBJWTAlgValues)
		}
	}

	// Build mso_mdoc format if we found any algorithms
	if len(mdocAlgs) > 0 {
		result.MsoMdoc = &openid4vp.MsoMdocFormat{}
		result.MsoMdoc.IssuerAuthAlgValues = make([]int, 0, len(mdocAlgs))
		for alg := range mdocAlgs {
			result.MsoMdoc.IssuerAuthAlgValues = append(result.MsoMdoc.IssuerAuthAlgValues, alg)
		}
		sort.Ints(result.MsoMdoc.IssuerAuthAlgValues)
		// DeviceAuth is the DEVICE's signature, not the issuer's, so it
		// is what this verifier can check and not what the issuer signs
		// with. Copying the issuer's list here meant an issuer whose key
		// is P-384 advertised deviceauth_alg_values [-35] and excluded
		// every ordinary mdoc bound to an ES256 hardware key.
		result.MsoMdoc.DeviceAuthAlgValues = make([]int, 0, len(mdoc.DeviceAuthAlgorithms))
		for _, alg := range mdoc.DeviceAuthAlgorithms {
			result.MsoMdoc.DeviceAuthAlgValues = append(result.MsoMdoc.DeviceAuthAlgValues, int(alg))
		}
		sort.Ints(result.MsoMdoc.DeviceAuthAlgValues)
	}

	return result
}

// toCOSEAlgID converts an untyped value to a COSE algorithm identifier (int),
// handling the numeric types that commonly appear when metadata is deserialized
// from JSON, YAML, or built from untyped Go structs.
func toCOSEAlgID(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int8:
		return int(n), true
	case int16:
		return int(n), true
	case int32:
		return int(n), true
	case int64:
		if n >= math.MinInt && n <= math.MaxInt {
			return int(n), true
		}
		return 0, false
	case float32:
		if n == float32(int(n)) {
			return int(n), true
		}
		return 0, false
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
		return 0, false
	case json.Number:
		if i, err := n.Int64(); err == nil {
			if i >= math.MinInt && i <= math.MaxInt {
				return int(i), true
			}
		}
		return 0, false
	default:
		return 0, false
	}
}
