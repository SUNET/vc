package verifier

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/SUNET/vc/pkg/nymauth"
)

// ErrNativeNotBuilt is what every native entry point returns in a build
// without the "zknative" tag, which is every default build of this repo
// (CGO_ENABLED=0, fully static). See native_cgo.go and native_stub.go.
var ErrNativeNotBuilt = errors.New("nymauth: this binary was built without the zknative tag, so no nym_auth proof can be checked")

// CircuitParams are the catalog descriptor's parameters for a nym_auth
// circuit build, passed to the native loader alongside the artifact.
//
// The loader checks the artifact against its own allowlist entry - its
// length, its SHA-256 and these parameters - and refuses anything else
// before parsing it. They are not advisory.
type CircuitParams struct {
	BlockEncHash uint32
	BlockEncSig  uint32
	// HashCircuitID and SigCircuitID are the descriptor's circuit ids,
	// hex as the catalog writes them.
	HashCircuitID string
	SigCircuitID  string
}

// coordinateBytes is the coordinate width THIS C ABI takes, which is
// how it takes Q: big-endian, fixed width, never minimally encoded.
//
// A property of the ABI and not of nym_auth: NymAuthCRequest declares
// uint8_t[32] for each coordinate, so this library carries a P-256 key
// and nothing else, whatever the catalog can express. Native refuses
// any other algorithm by name rather than truncating or padding a
// coordinate into these arrays.
const coordinateBytes = 32

// abiAlgorithm is the only signature algorithm this C ABI can carry.
//
// Named rather than inferred from coordinateBytes alone, because the
// width is what the arrays hold and the algorithm is what an operator
// configured; an error that says "this build takes ESP256" points at
// the allowlist entry, where the fix is.
const abiAlgorithm = nymauth.AlgES256

// Bounds on the transcript seed THIS C ABI takes, from
// zk_cred_longfellow_nymauth.h.
//
// Here and not in Request.Check, because they are this backend's and
// not the rulebook's: the shared digest vector's transcript is 12
// bytes and derives a correct e2, so a request carrying it is valid
// and simply cannot be verified by this library. Enforced at the
// flattening, where the length can be named, rather than at the
// native boundary, which reports it as a generic invalid input.
const (
	MinTranscriptBytes = 32
	MaxTranscriptBytes = 65536
)

// NativeRequest is Request flattened to exactly what the nym_auth C ABI
// takes (NymAuthCRequest in zk_cred_longfellow_nymauth.h).
//
// Separate from Request, and derived rather than built, for two
// reasons. The mapping is testable in a build without the native
// library, which is where most of the ways to get it wrong live; and
// the ABI's shape is the ABI's, not the request's - today it has one
// slot per age bound and no general predicate vector, and Request is
// deliberately not written that way (see functions.go).
type NativeRequest struct {
	IssuerKeyX, IssuerKeyY [coordinateBytes]byte
	Time                   string
	Earliest, Cutoff       string
	ChallengeDigest        [32]byte
	VerifierInput          [32]byte
	TranscriptSeed         []byte
}

// Native flattens a checked request for the native verifier.
//
// It refuses any predicate the ABI has no slot for. The C request
// carries an age window and nothing else, so a function the circuits
// would evaluate but this ABI cannot carry has to fail here: passing
// the request anyway would check the holder's proof against a statement
// missing one of the verifier's conditions, and report it as verified.
func (r Request) Native() (NativeRequest, error) {
	if err := r.Check(); err != nil {
		return NativeRequest{}, err
	}

	// Check has already agreed the issuer key and IssuerAlg name one
	// curve; what is left is whether this ABI can carry it.
	issuerAlg, _, err := nymauth.CheckAlgorithmPair(r.IssuerAlg, r.DeviceAlg)
	if err != nil {
		return NativeRequest{}, err
	}
	if issuerAlg.ID != abiAlgorithm {
		// Refused here rather than at the coordinate fill, which
		// would report a 48-byte P-384 coordinate as "too wide" and
		// leave an operator looking at a key rather than at the entry
		// that selected this library.
		//
		// Check above already refuses every algorithm this build has
		// no circuit for, because MdocChallengeDigest cannot produce
		// an e2 for a device that signs over anything but SHA-256 -
		// so today nothing reaches this line. It stays because the
		// two guard different things: that one is about the DIGEST
		// the circuits take, this one about the COORDINATE WIDTH
		// this ABI declares, and an algorithm that hashes to 32
		// bytes on a wider curve would pass the first and have to be
		// caught by the second.
		return NativeRequest{}, fmt.Errorf(
			"nymauth: this circuit library's C ABI carries a %d-byte coordinate, which is %s; the selected circuit is built for %s",
			coordinateBytes, abiAlgorithm, issuerAlg.ID)
	}

	timeStr, err := r.TimeString()
	if err != nil {
		return NativeRequest{}, err
	}

	e2, err := r.E2()
	if err != nil {
		return NativeRequest{}, err
	}

	if n := len(r.SessionTranscript); n < MinTranscriptBytes || n > MaxTranscriptBytes {
		return NativeRequest{}, fmt.Errorf("nymauth: the transcript seed is %d bytes; this circuit library takes %d to %d",
			n, MinTranscriptBytes, MaxTranscriptBytes)
	}

	earliest, cutoff := NoLowerBound, NoUpperBound
	for _, input := range r.Inputs {
		if input.FunctionID != FunctionAgeCheck {
			return NativeRequest{}, fmt.Errorf(
				"nymauth: function %q has no slot in the nym_auth C ABI, which carries an age window and nothing else; verifying without it would check a statement missing one of this request's conditions",
				input.FunctionID)
		}
		earliest = string(input.Values[InputEarliest])
		cutoff = string(input.Values[InputCutoff])
	}

	native := NativeRequest{
		Time:            timeStr,
		Earliest:        earliest,
		Cutoff:          cutoff,
		ChallengeDigest: e2,
		VerifierInput:   r.VerifierInput,
		TranscriptSeed:  r.SessionTranscript,
	}
	if err := fillCoordinate(native.IssuerKeyX[:], r.IssuerKey.X); err != nil {
		return NativeRequest{}, fmt.Errorf("nymauth: issuer key x: %w", err)
	}
	if err := fillCoordinate(native.IssuerKeyY[:], r.IssuerKey.Y); err != nil {
		return NativeRequest{}, fmt.Errorf("nymauth: issuer key y: %w", err)
	}
	return native, nil
}

// fillCoordinate writes v big-endian, left-padded, into dst.
//
// FillBytes rather than Bytes: a coordinate whose leading byte is zero
// encodes one byte shorter, and the circuits read a fixed 32. Passing
// the short form would shift every byte of Q by one and verify against
// a different key - which fails, but as a bad proof rather than as the
// encoding mistake it is. FillBytes panics on a value too wide for dst,
// so the width is checked first.
func fillCoordinate(dst []byte, v *big.Int) error {
	if v.Sign() < 0 {
		return fmt.Errorf("negative")
	}
	if byteLen := (v.BitLen() + 7) / 8; byteLen > len(dst) {
		return fmt.Errorf("%d bytes wide; this ABI's coordinate is at most %d", byteLen, len(dst))
	}
	v.FillBytes(dst)
	return nil
}
