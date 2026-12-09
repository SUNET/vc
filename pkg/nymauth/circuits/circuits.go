// Package circuits resolves which nym_auth circuit build a verifier
// may load, and produces its bytes.
//
// Everything here is cgo-free and has no opinion about proofs: it
// decides WHICH artifact, checks that the artifact is the one the
// operator allowed, and hands over the bytes. Loading them into a
// verifier handle needs the native library and lives behind the
// zknative build tag.
//
// The split is deliberate. The ways to get this wrong - an entry
// naming the wrong system or configuration, an artifact that is not
// the one allowed, two entries claiming one of each - are all decidable
// without a circuit, and a package that needs a 1 MB artifact and a C
// toolchain to test is one that gets tested less.
package circuits

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"sync"

	"github.com/SUNET/vc/pkg/model"
	"github.com/SUNET/vc/pkg/nymauth"
)

// ErrNoSuchCircuit is returned when nothing in the allowlist implements
// the proof system and configuration asked for.
//
// A distinct error because it is an ordinary operator state - a
// Verifier that allows ssc being asked for psc, or one that allows only
// Longfellow being handed a Vega presentation - and not a fault.
var ErrNoSuchCircuit = errors.New("nymauth: no allowed circuit implements this proof system and pseudonym configuration")

// Entry is one resolved allowlist entry: an allowed build, and how to
// get its bytes.
type Entry struct {
	SystemID string
	Config   string

	// IssuerAlg and DeviceAlg are the fully-specified algorithm
	// identifiers this build was built for, resolved: an entry that
	// named neither carries nymauth.DefaultAlgorithm in both.
	//
	// Resolved at construction rather than carried as the operator
	// wrote them, so everything downstream reads one spelling and an
	// empty field cannot reach a comparison.
	IssuerAlg string
	DeviceAlg string

	HashCircuitID string
	SigCircuitID  string
	BlockEncHash  uint32
	BlockEncSig   uint32

	// Path is the local artifact, when the entry names one.
	Path string
	// ID is the catalog circuit id, when the entry names one instead.
	ID string

	SHA256 string
	Bytes  int64
}

// String names this build the way a log line and an error should read
// it: the same text as the key it was stored under.
func (e Entry) String() string {
	return circuitKey{
		systemID:  e.SystemID,
		config:    e.Config,
		issuerAlg: e.IssuerAlg,
		deviceAlg: e.DeviceAlg,
	}.String()
}

// circuitKey is what identifies a build: the proof system a
// presentation states, the pseudonym configuration this Verifier asked
// for, and the two signature algorithms the circuit was built for.
//
// All four, because no three of them identify an artifact. One
// verifier may allow Longfellow and Vega for the same configuration -
// that is what lets a wallet choose between them - and they are
// different artifacts with different parameters. A P-256 and a P-384
// build of one system and configuration are likewise different
// artifacts: the curve is compiled into the circuit's arithmetic, not
// read from the key it is handed.
type circuitKey struct {
	systemID  string
	config    string
	issuerAlg string
	deviceAlg string
}

// String names a build the way a startup log and an error should read
// it. The algorithms are included only where they are not the default,
// so a deployment with none of this configured reads exactly as it did
// before the fields existed.
func (k circuitKey) String() string {
	out := k.systemID + " " + k.config
	if k.issuerAlg != nymauth.DefaultAlgorithm || k.deviceAlg != nymauth.DefaultAlgorithm {
		out += " " + k.issuerAlg + "/" + k.deviceAlg
	}
	return out
}

// selector is the part of a key a presentation can actually select on.
//
// The device algorithm is NOT in it. A nym_auth presentation states a
// system_id and the verifier supplies the configuration, and the
// issuer algorithm follows from the issuer key resolved off the
// credential's own chain - but nothing in a presentation names the
// device algorithm, because the device signature is inside the proof
// and never reaches this process. So two builds that differ only there
// cannot be told apart at selection time, and NewAllowlist refuses that
// pair rather than leaving a verifier to pick one.
type selector struct {
	systemID  string
	config    string
	issuerAlg string
}

func (s selector) String() string { return s.systemID + " " + s.config + " " + s.issuerAlg }

// Allowlist is the set of builds a Verifier may load, by proof system
// and configuration.
type Allowlist struct {
	byKey map[circuitKey]Entry

	// bySelector is what a presentation resolves through: the three
	// parts of a key that a presentation and the resolved issuer key
	// supply between them. Built beside byKey, and NewAllowlist
	// refuses any allowlist where it would lose an entry.
	bySelector map[selector]circuitKey

	mu     sync.Mutex
	loaded map[circuitKey][]byte
}

// NewAllowlist checks a configured allowlist and returns it resolved.
//
// At construction, so a deployment whose allowlist cannot be honoured
// fails at startup rather than at the first presentation - where the
// operator would see a refused proof and have no reason to suspect
// the configuration.
func NewAllowlist(cfg model.NymAuthCircuits) (*Allowlist, error) {
	list := &Allowlist{
		byKey:      make(map[circuitKey]Entry, len(cfg.Allow)),
		bySelector: make(map[selector]circuitKey, len(cfg.Allow)),
	}

	// The sources, here rather than as a struct tag, so a deployment
	// with nym_auth off is not stopped by a source nothing will read.
	for i, source := range cfg.Sources {
		where := fmt.Sprintf("verifier.nym_auth.circuits.sources[%d]", i)
		parsed, err := url.Parse(source)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a URL: %w", where, source, err)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			// A catalog is fetched over the network; anything else is
			// a value that will fail at the first fetch, with nothing
			// pointing back at the configuration.
			return nil, fmt.Errorf("%s: %q is not an http(s) URL", where, source)
		}
		if parsed.Host == "" {
			return nil, fmt.Errorf("%s: %q has no host", where, source)
		}
	}

	for i, entry := range cfg.Allow {
		where := fmt.Sprintf("verifier.nym_auth.circuits.allow[%d]", i)

		if err := nymauth.CheckSystemID(entry.SystemID); err != nil {
			// The system decides which circuit library checks the
			// proof. An entry that does not name one this build knows
			// is an artifact with no verifier to hand it to.
			return nil, fmt.Errorf("%s: %w", where, err)
		}

		switch entry.Config {
		case nymauth.ConfigKnownOffenderMatchingSSC, nymauth.ConfigKnownOffenderMatchingPSC:
		default:
			// Refused rather than passed through. The configuration
			// decides the pseudonym's domain separator, so an
			// unrecognised one is a build this code cannot reason
			// about at all.
			return nil, fmt.Errorf("%s: %q is not a known-offender-matching configuration", where, entry.Config)
		}

		issuerAlg, deviceAlg, err := nymauth.CheckAlgorithmPair(entry.IssuerAlg, entry.DeviceAlg)
		if err != nil {
			// The algorithms decide which curve's arithmetic the
			// circuit was built around. An identifier this build does
			// not implement, a deprecated polymorphic one that names
			// no curve, or a mixed pair are all artifacts this
			// verifier has no way to check a proof with - and saying
			// so at startup is the difference between a configuration
			// error and a presentation that is refused for no stated
			// reason.
			return nil, fmt.Errorf("%s: %w", where, err)
		}

		key := circuitKey{
			systemID:  entry.SystemID,
			config:    entry.Config,
			issuerAlg: issuerAlg.ID,
			deviceAlg: deviceAlg.ID,
		}
		if _, clash := list.byKey[key]; clash {
			// Two builds for one system and configuration. Refused
			// rather than resolved by order: both claim to implement
			// the same pseudonym function for the same prover, only
			// one can be right, and a verifier picking by position
			// would verify against whichever the operator happened to
			// write first.
			//
			// Two entries that differ only in system_id are NOT a
			// clash - that is a verifier offering both proof systems,
			// which is part of why the key has four parts - and nor
			// are two that differ in the algorithms they were built
			// for.
			return nil, fmt.Errorf("%s: a second circuit is allowed for %s", where, key)
		}
		if existing, clash := list.bySelector[key.selector()]; clash {
			// Two builds one presentation could not be told apart by.
			// They differ in the device algorithm alone, and nothing
			// in a presentation names it - see selector. Refused
			// rather than resolved by order, for the same reason a
			// duplicate key is: a verifier picking by position would
			// check the device signature against whichever curve the
			// operator happened to write first.
			//
			// UNREACHABLE TODAY, and kept anyway. CheckAlgorithmPair
			// refuses a mixed pair, so the device algorithm equals
			// the issuer's on every entry that gets this far, and
			// the three parts of a selector therefore fix the fourth.
			// The day a mixed pair becomes verifiable - which is the
			// open question in
			// https://github.com/sirosfoundation/go-zk-circuits/issues/48
			// - this ambiguity returns, and a guard that was deleted
			// because nothing reached it is one nobody adds back.
			// TestMixedPairRefusalIsWhatKeepsSelectionUnambiguous
			// pins the relationship the two checks have.
			return nil, fmt.Errorf(
				"%s: this circuit and %s differ only in the device algorithm (%s and %s), which no presentation names, so neither can be selected",
				where, existing, existing.deviceAlg, key.deviceAlg)
		}

		// The four circuit parameters are LONGFELLOW'S, not nym_auth's.
		// They describe a Ligero build - two circuit ids and the two
		// block_enc parameters - and its loader refuses an artifact
		// that does not match them. Vega has no counterpart: it
		// derives its verifier key from the R1CS shapes themselves,
		// so the artifact digest IS the circuit's identity and there
		// is nothing else to pin.
		//
		// So they are required for one system and refused for the
		// other. Refused rather than ignored, because a Vega entry
		// carrying them is a Longfellow entry someone copied and
		// edited, and ignoring them would let it start while naming
		// parameters nothing will ever check.
		if err := checkCircuitParams(entry, where); err != nil {
			return nil, err
		}
		if _, err := hex.DecodeString(entry.ArtifactSHA256); err != nil || len(entry.ArtifactSHA256) != 2*sha256.Size {
			return nil, fmt.Errorf("%s: artifact_sha256 is not a 64-character hex SHA-256", where)
		}
		if entry.ArtifactBytes <= 0 {
			return nil, fmt.Errorf("%s: artifact_bytes must be positive", where)
		}
		if (entry.ArtifactPath == "") == (entry.ArtifactID == "") {
			return nil, fmt.Errorf("%s: name exactly one of artifact_path and artifact_id", where)
		}
		if entry.ArtifactID != "" && len(cfg.Sources) == 0 {
			// An id with nowhere to fetch it from. Refused rather
			// than deferred: the catalog does not publish nym_auth
			// descriptors today, so this is far more likely to be a
			// configuration written against a catalog that does not
			// exist than a source list forgotten.
			return nil, fmt.Errorf("%s: names artifact_id %q but no verifier.nym_auth.circuits.sources are configured", where, entry.ArtifactID)
		}

		list.byKey[key] = Entry{
			SystemID:      entry.SystemID,
			Config:        entry.Config,
			IssuerAlg:     issuerAlg.ID,
			DeviceAlg:     deviceAlg.ID,
			HashCircuitID: entry.HashCircuitID,
			SigCircuitID:  entry.SigCircuitID,
			BlockEncHash:  entry.BlockEncHash,
			BlockEncSig:   entry.BlockEncSig,
			Path:          entry.ArtifactPath,
			ID:            entry.ArtifactID,
			SHA256:        entry.ArtifactSHA256,
			Bytes:         entry.ArtifactBytes,
		}
		list.bySelector[key.selector()] = key
	}
	return list, nil
}

// selector is the part of this key a presentation resolves through.
func (k circuitKey) selector() selector {
	return selector{systemID: k.systemID, config: k.config, issuerAlg: k.issuerAlg}
}

// checkCircuitParams applies the per-system rule for the four
// Longfellow parameters.
func checkCircuitParams(entry model.NymAuthCircuit, where string) error {
	switch entry.SystemID {
	case nymauth.SystemLongfellowNymAuth:
		if err := checkCircuitID(entry.HashCircuitID, where, "hash_circuit_id"); err != nil {
			return err
		}
		if err := checkCircuitID(entry.SigCircuitID, where, "sig_circuit_id"); err != nil {
			return err
		}
		if entry.HashCircuitID == entry.SigCircuitID {
			return fmt.Errorf("%s: the hash and signature circuit ids are the same, which no real build has", where)
		}
		// Both Ligero parameters, and both non-zero. Dropping the
		// struct tags (they ran whether or not the feature was
		// enabled) moved every field's check here, and a zero
		// block_enc is not a default - it is a parameter the loader
		// compares against its allowed build and refuses, after the
		// artifact has been read and hashed, with a status code that
		// says "bad circuit" and not "you left a number out".
		if entry.BlockEncHash == 0 {
			return fmt.Errorf("%s: block_enc_hash is zero; it is the hash circuit's Ligero parameter and the loader checks it", where)
		}
		if entry.BlockEncSig == 0 {
			return fmt.Errorf("%s: block_enc_sig is zero; it is the signature circuit's Ligero parameter and the loader checks it", where)
		}
		return nil

	case nymauth.SystemVegaNymAuth:
		for _, named := range []struct {
			what string
			set  bool
		}{
			{"hash_circuit_id", entry.HashCircuitID != ""},
			{"sig_circuit_id", entry.SigCircuitID != ""},
			{"block_enc_hash", entry.BlockEncHash != 0},
			{"block_enc_sig", entry.BlockEncSig != 0},
		} {
			if named.set {
				return fmt.Errorf("%s: %s is a Longfellow parameter and this entry is %s; a Vega circuit is identified by its shapes digest alone, so nothing would ever check it",
					where, named.what, entry.SystemID)
			}
		}
		return nil

	default:
		// Unreachable: CheckSystemID ran first. Here so a system
		// added to that list without a rule here is a refusal rather
		// than an entry whose parameters nothing checks.
		return fmt.Errorf("%s: no circuit-parameter rule for system %q", where, entry.SystemID)
	}
}

func checkCircuitID(value, where, what string) error {
	if _, err := hex.DecodeString(value); err != nil {
		return fmt.Errorf("%s: %s is not hex", where, what)
	}
	if value == "" {
		return fmt.Errorf("%s: %s is empty", where, what)
	}
	return nil
}

// Preload reads and checks every LOCAL artifact.
//
// At startup, so a missing file, a wrong length or a wrong digest is a
// refusal to start rather than a refused proof later - which is what
// the configuration check promises and what NewAllowlist alone does
// not do, since it only sees the entry and never the bytes.
//
// Catalog ids are skipped deliberately: nothing resolves one yet, and
// refusing to start over an unresolvable id would be refusing over a
// feature that has not arrived. They are refused at load instead, with
// a message saying so.
func (a *Allowlist) Preload(ctx context.Context) error {
	for key, entry := range a.byKey {
		if entry.Path == "" {
			continue
		}
		if _, err := a.artifact(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

// Entry returns the allowed build for a proof system, a pseudonym
// configuration and the issuer's signature algorithm.
//
// issuerAlg comes from the issuer key resolved off the credential's
// own chain, not from anything the holder sent, and an empty one means
// nymauth.DefaultAlgorithm - so a caller that has not been taught
// about algorithms yet resolves the P-256 build, which is every build
// published so far.
func (a *Allowlist) Entry(systemID, config, issuerAlg string) (Entry, error) {
	key, err := a.key(systemID, config, issuerAlg)
	if err != nil {
		return Entry{}, err
	}
	return a.byKey[key], nil
}

// key resolves what a presentation supplies to the build it selects.
func (a *Allowlist) key(systemID, config, issuerAlg string) (circuitKey, error) {
	alg, err := nymauth.ResolveAlgorithm(issuerAlg)
	if err != nil {
		// Not ErrNoSuchCircuit: the allowlist was never consulted.
		// An algorithm this build does not implement is a credential
		// it cannot verify at all, which is a different answer from
		// "nothing here implements that", and wrapping it as the
		// latter would send an operator looking at their allowlist
		// for a build no entry could name.
		return circuitKey{}, err
	}
	want := selector{systemID: systemID, config: config, issuerAlg: alg.ID}
	key, ok := a.bySelector[want]
	if !ok {
		return circuitKey{}, fmt.Errorf("%w: %s", ErrNoSuchCircuit, want)
	}
	return key, nil
}

// Allowed names every allowed build, as "<system_id> <config>" with
// the algorithm pair appended where it is not the default, sorted so a
// startup log reads the same way twice.
func (a *Allowlist) Allowed() []string {
	out := make([]string, 0, len(a.byKey))
	for key := range a.byKey {
		out = append(out, key.String())
	}
	sort.Strings(out)
	return out
}

// Artifact returns the decompressed circuit bytes for a
// configuration, checked against the allowlist entry and cached.
//
// Cached because a circuit is on the order of a megabyte and is read
// per presentation otherwise; the bytes are immutable once checked, so
// the cache cannot serve anything the first read did not verify.
//
// The checks are the operator's own statement, re-made here rather
// than left to the native loader. The loader does check - it refuses
// an artifact whose length, SHA-256 or parameters do not match its
// entry - but it refuses with a status code, and an operator reading
// "bad circuit" has no way to tell a corrupt download from a wrong
// digest from a stale path.
func (a *Allowlist) Artifact(ctx context.Context, systemID, config, issuerAlg string) ([]byte, error) {
	key, err := a.key(systemID, config, issuerAlg)
	if err != nil {
		return nil, err
	}
	return a.artifact(ctx, key)
}

// artifact is Artifact with the build already resolved, so Preload -
// which is iterating the keys themselves - does not resolve each one
// back through a selector it just came from.
func (a *Allowlist) artifact(ctx context.Context, key circuitKey) ([]byte, error) {
	entry := a.byKey[key]

	a.mu.Lock()
	defer a.mu.Unlock()
	if cached, ok := a.loaded[key]; ok {
		return cached, nil
	}

	raw, err := a.read(ctx, entry)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != entry.Bytes {
		return nil, fmt.Errorf("nymauth: the circuit artifact for %s is %d bytes; the allowlist says %d",
			key, len(raw), entry.Bytes)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
		return nil, fmt.Errorf("nymauth: the circuit artifact for %s hashes to %s; the allowlist says %s",
			key, got, entry.SHA256)
	}

	if a.loaded == nil {
		a.loaded = map[circuitKey][]byte{}
	}
	a.loaded[key] = raw
	return raw, nil
}

// read produces the artifact's bytes, without checking them.
func (a *Allowlist) read(_ context.Context, entry Entry) ([]byte, error) {
	if entry.Path == "" {
		// A catalog id. Nothing resolves one yet, and saying so is
		// better than returning bytes from somewhere unintended: the
		// published catalog carries no nym_auth descriptors, so there
		// is nothing to fetch and no shape to fetch it in.
		return nil, fmt.Errorf("nymauth: circuit %q %q is configured as catalog id %q, which this build cannot resolve yet; use artifact_path",
			entry.SystemID, entry.Config, entry.ID)
	}

	file, err := os.Open(entry.Path)
	if err != nil {
		return nil, fmt.Errorf("nymauth: circuit artifact for %q %q: %w", entry.SystemID, entry.Config, err)
	}
	defer file.Close()

	// Bounded by the allowlist's own declared length, plus one byte so
	// an artifact that is too LONG is detected rather than silently
	// truncated to the expected size and then hashed.
	raw, err := io.ReadAll(io.LimitReader(file, entry.Bytes+1))
	if err != nil {
		return nil, fmt.Errorf("nymauth: circuit artifact for %q %q: %w", entry.SystemID, entry.Config, err)
	}
	return raw, nil
}
