package nymauth

import (
	"crypto"
	"crypto/elliptic"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"fmt"
	"slices"
	"sort"
)

// Fully-specified signature algorithm identifiers (RFC 9864), as the
// zk-circuits catalog names the two algorithms a circuit build is
// built for.
//
// A circuit is built for ONE issuer algorithm and ONE device
// algorithm. The curve is compiled into the arithmetic - the circuit
// carries field constants and a fixed coordinate width - so a build is
// not a thing that accepts whichever key it is handed. Naming them
// makes that statement checkable here instead of leaving it to a proof
// that fails for no stated reason.
//
// Only the ECDSA algorithms the catalog can express for these circuits
// are listed. Ed25519, the Brainpool curves, RSA and ML-DSA are in the
// catalog's vocabulary and are not here: this package would have to
// refuse them anyway, and an entry naming one should say "this build
// does not implement it" rather than "no such algorithm".
const (
	AlgES256 = "ESP256"
	AlgES384 = "ESP384"
	AlgES512 = "ESP512"
)

// DefaultAlgorithm is what an absent issuer or device algorithm means.
//
// The catalog gained these fields after the first circuits were
// published, and every entry that predates them is a P-256 build. A
// descriptor from an old cached manifest, or from a mirror that drops
// members it does not know, therefore carries neither field, and
// reading that as ESP256 is the transition rule the catalog states.
//
// It applies to an ABSENT field only. An identifier this package does
// not know is refused and never read as this value - a build whose
// algorithm nobody here recognises is not a P-256 build, and treating
// it as one would check a proof against the wrong curve's arithmetic.
const DefaultAlgorithm = AlgES256

// SignatureAlgorithm is what this package needs to know about one
// algorithm to check a request against a build made for it.
type SignatureAlgorithm struct {
	// ID is the fully-specified identifier, as a catalog entry and
	// this deployment's configuration name it.
	ID string

	// Curve is the key's curve, for comparing against a resolved
	// issuer key.
	Curve elliptic.Curve

	// CoordinateBytes is the fixed width the circuits take a
	// coordinate in: big-endian, left-padded, never minimally
	// encoded.
	CoordinateBytes int

	// Hash is the digest this algorithm signs over, which for the
	// fully-specified P-curve algorithms follows the curve.
	//
	// It is what a device signature's prehash is, so it is also what
	// a circuit's challenge would have to be for a build on this
	// algorithm. The nym_auth circuits take a 32-byte e2, so today
	// only SHA-256 fits - see MdocChallengeDigest, which refuses the
	// rest rather than hand back a digest no prover computed.
	Hash crypto.Hash

	// COSEProtected is the serialised COSE protected header a device
	// signature over this algorithm carries on the wire, which is what
	// goes into the Sig_structure the circuit's challenge is derived
	// from.
	//
	// THESE ARE THE DEPRECATED POLYMORPHIC COSE VALUES - -7, -35 and
	// -36 - and not the identifier's own. RFC 9864 registered a fresh
	// COSE value for each fully-specified identifier (ESP256 is -9,
	// ESP384 -51, ESP512 -52), and NONE of them appears here. An mdoc
	// device signature carries the RFC 9053 value, because that is
	// what ISO/IEC 18013-5 credentials are signed with and what every
	// wallet puts in the header today. The identifier names the pair
	// of algorithm and curve for configuration; the wire header is a
	// separate fact about the bytes being signed.
	//
	// So do not "correct" these to the fully-specified values. The
	// holder's device signed over a Sig_structure containing these
	// exact bytes, and the circuit's challenge is a digest of that
	// structure: changing one byte here changes e2, and every proof
	// stops verifying with no indication of why.
	//
	// The bytes rather than the integer, because that is what the
	// Sig_structure holds, and encoding the same map in two places is
	// a way for the two copies to differ.
	COSEProtected []byte
}

// CoordinateBytes is ceil(bits/8) of the curve's field, which is the
// width the circuits take a coordinate in. P-521 is 66, not 64: its
// field is 521 bits.
//
// COSEProtected is the serialised wire header: {1: -7} is a1 01 26,
// {1: -35} is a1 01 38 22 and {1: -36} is a1 01 38 23. See the field's
// own documentation for why these are the deprecated values.
var algorithms = map[string]SignatureAlgorithm{
	AlgES256: {ID: AlgES256, Curve: elliptic.P256(), CoordinateBytes: 32, Hash: crypto.SHA256, COSEProtected: []byte{0xa1, 0x01, 0x26}},
	AlgES384: {ID: AlgES384, Curve: elliptic.P384(), CoordinateBytes: 48, Hash: crypto.SHA384, COSEProtected: []byte{0xa1, 0x01, 0x38, 0x22}},
	AlgES512: {ID: AlgES512, Curve: elliptic.P521(), CoordinateBytes: 66, Hash: crypto.SHA512, COSEProtected: []byte{0xa1, 0x01, 0x38, 0x23}},
}

// deprecatedAlgorithms are the polymorphic identifiers RFC 9864
// deprecates (Sections 4.1.2 and 4.2.2), mapped to what names the same
// algorithm unambiguously.
//
// Refused with the replacement named, rather than quietly accepted as
// it. A polymorphic identifier does not name a curve: COSE ES256 is
// -7, which is ECDSA with SHA-256 on whatever curve the key turns out
// to be. Resolving it here would mean guessing which build an operator
// meant, and the guess that looks safest - the P-256 one, because it
// is what everything is today - is exactly the guess that silently
// does the wrong thing on the day it is not.
var deprecatedAlgorithms = map[string]string{
	"ES256": AlgES256,
	"ES384": AlgES384,
	"ES512": AlgES512,
	"EdDSA": "Ed25519 or Ed448",
}

// Algorithms names every algorithm this build knows, in a stable
// order.
func Algorithms() []string {
	out := make([]string, 0, len(algorithms))
	for id := range algorithms {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ResolveAlgorithm returns the algorithm an identifier names, reading
// an empty one as DefaultAlgorithm.
//
// Fail-closed on everything else. An identifier from a vocabulary this
// build does not carry, or one it carries but does not implement, is
// an error and never a fallback: see DefaultAlgorithm.
func ResolveAlgorithm(id string) (SignatureAlgorithm, error) {
	if id == "" {
		id = DefaultAlgorithm
	}
	if alg, ok := algorithms[id]; ok {
		// A copy of the header bytes, not the table's own slice. The
		// struct goes out by value but the slice header does not, so
		// a caller that wrote through it would change the protected
		// header every later challenge is built from - and a wrong
		// header is a challenge no prover computed, which surfaces
		// as unrelated proofs failing to verify.
		alg.COSEProtected = slices.Clone(alg.COSEProtected)
		return alg, nil
	}
	if replacement, ok := deprecatedAlgorithms[id]; ok {
		return SignatureAlgorithm{}, fmt.Errorf(
			"nymauth: %q is a deprecated polymorphic algorithm identifier that names no curve; name %s instead",
			id, replacement)
	}
	return SignatureAlgorithm{}, fmt.Errorf(
		"nymauth: %q is not a signature algorithm this build implements; it knows %v", id, Algorithms())
}

// CheckAlgorithmPair refuses a pair of algorithms this build cannot
// reason about as one circuit.
//
// Mixed pairs are refused. The catalog can express an issuer and a
// device key on different curves - ESP384 over ESP256 - and whether
// such a circuit handles both natively or emulates one is open
// (https://github.com/sirosfoundation/go-zk-circuits/issues/48). Until
// it is decided, a consumer that picked one side would be checking
// half the statement against the wrong arithmetic, so this names the
// pair and refuses it instead.
func CheckAlgorithmPair(issuerAlg, deviceAlg string) (issuer, device SignatureAlgorithm, err error) {
	issuer, err = ResolveAlgorithm(issuerAlg)
	if err != nil {
		return SignatureAlgorithm{}, SignatureAlgorithm{}, fmt.Errorf("issuer algorithm: %w", err)
	}
	device, err = ResolveAlgorithm(deviceAlg)
	if err != nil {
		return SignatureAlgorithm{}, SignatureAlgorithm{}, fmt.Errorf("device algorithm: %w", err)
	}
	if issuer.ID != device.ID {
		return SignatureAlgorithm{}, SignatureAlgorithm{}, fmt.Errorf(
			"nymauth: this build has no circuit for a mixed algorithm pair, issuer %s with device %s",
			issuer.ID, device.ID)
	}
	return issuer, device, nil
}

// AlgorithmForCurve names the algorithm a key on this curve is used
// with, which is how a resolved issuer key selects the circuit build
// it can be verified against.
//
// The curve alone decides it, among the algorithms here: each names a
// distinct curve, and the hash follows the curve for the P-curve
// ECDSA algorithms RFC 9864 fully specifies. A curve this build knows
// no algorithm for is an error and never DefaultAlgorithm - reading
// an unknown curve as P-256 is how a key gets checked against
// arithmetic it was never on.
func AlgorithmForCurve(curve elliptic.Curve) (SignatureAlgorithm, error) {
	if curve == nil {
		return SignatureAlgorithm{}, fmt.Errorf("nymauth: the key names no curve")
	}
	for _, id := range Algorithms() {
		if algorithms[id].Curve == curve {
			// Through ResolveAlgorithm, so this cannot be the one
			// lookup that hands out the table's own header slice.
			return ResolveAlgorithm(id)
		}
	}
	return SignatureAlgorithm{}, fmt.Errorf(
		"nymauth: no nym_auth circuit algorithm uses %s; this build knows %v",
		curve.Params().Name, Algorithms())
}
