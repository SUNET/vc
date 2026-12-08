package cache

import (
	"reflect"
	"strings"
	"time"

	"github.com/SUNET/vc/pkg/openid4vci"
	"github.com/SUNET/vc/pkg/openid4vp"

	"github.com/go-playground/validator/v10"
)

// AuthorizationContext.Validate below builds its own minimal
// *validator.Validate, because pkg/helpers.NewValidator resolves tag names
// differently (json vs. yaml-preferring) and reusing it here would change
// error messages for every other field on this struct. Only the constructor
// is separate: the safe_key guard itself comes from openid4vci.

// ExternalAPIParams holds what the preparing caller says about the data to
// fetch from an external API, one typed block per remote type.
type ExternalAPIParams struct {
	EduAPI *EduAPIParams `json:"eduapi,omitempty" bson:"eduapi,omitempty" validate:"omitempty"`
	OEAPI  *OEAPIParams  `json:"oeapi,omitempty" bson:"oeapi,omitempty" validate:"omitempty"`
}

// EduAPIParams selects the data to fetch from an Edu-API remote.
type EduAPIParams struct {
	// EducationOfferingID is the sourcedId of the education offering to issue
	// for, matched whatever the enrollment's status.
	EducationOfferingID string `json:"education_offering_id" bson:"education_offering_id" validate:"required,max=256,printascii"`
}

// OEAPIParams selects the data to fetch from an OEAPI remote. The two ids are
// independent and at least one is required. An empty one keeps the person's
// first active association of that kind.
type OEAPIParams struct {
	// CourseOfferingID is the courseOfferingId of the course offering to issue for.
	CourseOfferingID string `json:"course_offering_id,omitempty" bson:"course_offering_id,omitempty" validate:"required_without=ProgrammeOfferingID,omitempty,max=256,printascii"`

	// ProgrammeOfferingID is the programmeOfferingId of the programme offering to issue for.
	ProgrammeOfferingID string `json:"programme_offering_id,omitempty" bson:"programme_offering_id,omitempty" validate:"required_without=CourseOfferingID,omitempty,max=256,printascii"`
}

// Set returns the names of the blocks that are present.
func (p *ExternalAPIParams) Set() []string {
	if p == nil {
		return nil
	}
	var names []string
	if p.EduAPI != nil {
		names = append(names, "eduapi")
	}
	if p.OEAPI != nil {
		names = append(names, "oeapi")
	}
	return names
}

// SessionStatus represents the status of an OIDC session
type SessionStatus string

const (
	SessionStatusPending              SessionStatus = "pending"
	SessionStatusAwaitingPresentation SessionStatus = "awaiting_presentation"
	SessionStatusCodeIssued           SessionStatus = "code_issued"
	SessionStatusTokenIssued          SessionStatus = "token_issued"
	SessionStatusCompleted            SessionStatus = "completed"
	SessionStatusExpired              SessionStatus = "expired"
	SessionStatusError                SessionStatus = "error"

	// MaxPreAuthRedeemers is the maximum number of distinct clients that can
	// redeem a single pre-authorized code. This prevents unbounded growth of
	// the RedeemedBy array and child sessions if a code leaks.
	MaxPreAuthRedeemers = 10

	// MaxTXCodeAttempts caps the number of transaction-code (PIN) attempts
	// per pre-authorized code. Once reached, the code is forfeited so an
	// attacker who obtains the code cannot brute-force the PIN by
	// distributing guesses across IPs (OID4VCI §6.3).
	MaxTXCodeAttempts = 5
)

// Token represents an access token with expiration
type Token struct {
	AccessToken    string `json:"access_token" bson:"access_token" validate:"required,max=4096,printascii"`
	ExpiresAt      int64  `json:"expires_at" bson:"expires_at" validate:"required"`
	DPoPThumbprint string `json:"dpop_thumbprint,omitempty" bson:"dpop_thumbprint,omitempty" validate:"omitempty,max=128,printascii"`
}

// AuthorizationContext is the unified model for OIDC/OpenID4VP sessions
// It supports both issuer credential issuance flows and verifier presentation/RP flows
type AuthorizationContext struct {
	// Core session fields
	SessionID string        `json:"session_id" bson:"session_id" validate:"required,max=128,printascii"`
	Status    SessionStatus `json:"status,omitempty" bson:"status,omitempty" validate:"omitempty,max=32,printascii"`
	CreatedAt time.Time     `json:"created_at" bson:"created_at,omitempty"`
	ExpiresAt int64         `json:"expires_at" bson:"expires_at"`

	// SourceSessionID references the parent session from which this session was
	// derived. Used in the pre-authorized code flow where each client redemption
	// creates a new child session that still needs access to the original
	// session's credential documents.
	SourceSessionID string `json:"source_session_id,omitempty" bson:"source_session_id,omitempty" validate:"omitempty,max=128,printascii"`

	// IssuanceID is the opaque handle a customer service polls to follow this
	// issuance. Distinct from IssuerState and the pre-authorized code, which are
	// bearer secrets and must not be handed to the caller's status checks.
	IssuanceID string `json:"issuance_id,omitempty" bson:"issuance_id,omitempty" validate:"omitempty,max=128,printascii"`

	// Client and authorization fields
	// ClientID is this deployment's own identifier for the flow - the
	// issuance path stores "x509_san_dns:<host>", and the verifier stores an
	// RP client_id. WalletClientID is the one the wallet sent, in PAR.
	//
	// Both are 512 characters, not 128, because the wallet's may be a DID: a
	// did:jwk over a P-256 key is around 175. The bound is kept in step with
	// openid4vci.TokenRequest.ClientID, where the same wallet-supplied value
	// arrives at the token endpoint.
	ClientID            string   `json:"client_id" bson:"client_id" validate:"omitempty,max=512,printascii"`
	WalletClientID      string   `json:"wallet_client_id,omitempty" bson:"wallet_client_id,omitempty" validate:"omitempty,max=512,printascii"`
	Scopes              []string `json:"scopes,omitempty" bson:"scopes,omitempty"`
	State               string   `json:"state,omitempty" bson:"state,omitempty" validate:"omitempty,max=500,printascii"`
	Nonce               string   `json:"nonce,omitempty" bson:"nonce,omitempty" validate:"omitempty,max=128,printascii"`
	CodeChallenge       string   `json:"code_challenge,omitempty" bson:"code_challenge,omitempty" validate:"omitempty,max=128,printascii"`
	CodeChallengeMethod string   `json:"code_challenge_method,omitempty" bson:"code_challenge_method,omitempty" validate:"omitempty,max=16,printascii"`

	// AuthSession is the opaque handle that carries one Interactive
	// Authorization exchange across its several requests (OpenID4VCI 1.1,
	// profiling draft-ietf-oauth-first-party-apps §5.3.1).
	//
	// Opaque to the wallet, and REGENERATED on every challenge response -
	// the specification requires each response to carry a distinct value,
	// so this is rotated rather than reused. The wallet echoes the most
	// recent one.
	//
	// Looking the context up by this value, rather than by anything the
	// presentation itself carries, is what defends against session
	// fixation: a presentation answering some other exchange's nonce
	// cannot resolve to this context at all.
	AuthSession string `json:"auth_session,omitempty" bson:"auth_session,omitempty" validate:"omitempty,max=128,printascii"`

	// IssuerState is the handle an issuer-initiated Credential Offer
	// carries, joining a session the Issuer already has - a portal where
	// the user authenticated and chose what is being issued - to the
	// wallet-initiated exchange that follows.
	//
	// OpenID4VCI 1.0 defines it for the Authorization Endpoint. Nothing
	// in the 1.1 Interactive Authorization text says how an
	// issuer-initiated offer reaches the Authorization Challenge
	// Endpoint, so this server accepts it there too
	// (openid/OpenID4VCI#815); see the Challenge Endpoint's own
	// documentation.
	IssuerState string `json:"issuer_state,omitempty" bson:"issuer_state,omitempty" validate:"omitempty,max=128,printascii"`

	// IdentityMatch is the rule the preparing caller supplied for
	// deciding whether the Holder who presents a credential is the one
	// this issuance was prepared for.
	//
	// Carried on the context rather than taken from configuration because
	// only the caller knows what "the same user" means for its own
	// session. Nil means no such rule was given, which is a different
	// thing from a rule that matches anything - IdentityMatch.Validate
	// refuses the latter.
	IdentityMatch *openid4vci.IdentityMatch `json:"identity_match,omitempty" bson:"identity_match,omitempty" validate:"omitempty"`

	// AuthSessionDPoPThumbprint binds the Interactive Authorization
	// exchange to the DPoP key that began it, when DPoP is in use.
	//
	// Distinct from Token.DPoPThumbprint, which is set when an access
	// token is issued and so does not exist yet during this exchange.
	// OpenID4VCI 1.1 requires every request carrying an auth_session to
	// present the same key, so it has to be recorded at the start.
	AuthSessionDPoPThumbprint string `json:"auth_session_dpop_thumbprint,omitempty" bson:"auth_session_dpop_thumbprint,omitempty" validate:"omitempty,max=128,printascii"`

	// InteractiveAuthorization marks a context opened by the
	// Authorization Challenge Endpoint, so that it can only be answered
	// there.
	//
	// The channel is part of what the request said. An Interactive
	// Authorization request names ia_post.jwt and carries the challenge
	// endpoint's origin in expected_origins, and the endpoint verifies
	// holder binding before it will accept the presentation. The
	// browser-mediated /verification/direct_post endpoint resolves a
	// context by EphemeralEncryptionKeyID - which this context also has,
	// and whose kid the wallet was given in the request's client_metadata
	// - and runs the same pipeline WITHOUT that verification.
	//
	// So without this marker the two channels were interchangeable in one
	// direction: a wallet could complete its own challenge honestly, then
	// post a copied credential with a self-signed key binding proof to the
	// other endpoint, overwrite VerifiedClaims on the context its own
	// authorization code belongs to, and redeem that code for a credential
	// built from someone else's claims. Clearing the auth_session does not
	// stop it, because that only removes the auth_session index.
	//
	// A bool rather than a cleared field, for the same reason
	// AuthSessionDPoPThumbprint is: it has to survive the handle being
	// consumed, which is exactly when the attack is available.
	InteractiveAuthorization bool `json:"interactive_authorization,omitempty" bson:"interactive_authorization,omitempty"`

	// Authorization code fields
	Code      string `json:"code,omitempty" bson:"code,omitempty" validate:"omitempty,max=128,printascii"`
	Forfeited bool   `json:"forfeited,omitempty" bson:"forfeited,omitempty"`

	// PreAuthorized marks the context as belonging to an OID4VCI
	// pre-authorized code offer. The token endpoint rejects cross-grant
	// use so a pre-auth code cannot be redeemed via authorization_code
	// (which would skip the tx_code check) and vice versa.
	PreAuthorized bool `json:"pre_authorized,omitempty" bson:"pre_authorized,omitempty"`

	// RedeemedBy tracks DPoP thumbprints that have redeemed a pre-authorized code.
	// Pre-authorized codes may be redeemed by multiple distinct clients (each
	// identified by a unique DPoP key), but a given client must not redeem
	// the same code twice.
	RedeemedBy []string `json:"redeemed_by,omitempty" bson:"redeemed_by,omitempty"`

	// TXCode is the transaction code (PIN) the wallet must present at the
	// token endpoint for a pre-authorized credential offer. Empty when the
	// offer does not require a PIN. Bound matches openid4vci.TokenRequest.TXCode.
	TXCode string `json:"tx_code,omitempty" bson:"tx_code,omitempty" validate:"omitempty,max=64,printascii"`

	// TXCodeAttempts counts the number of tx_code (PIN) attempts consumed
	// for this pre-authorized code. Bounded by MaxTXCodeAttempts.
	TXCodeAttempts int `json:"tx_code_attempts,omitempty" bson:"tx_code_attempts,omitempty"`

	// Token fields
	Token       *Token `json:"token,omitempty" bson:"token,omitempty"`
	AccessToken string `json:"access_token,omitempty" bson:"access_token,omitempty" validate:"omitempty,max=16384,printascii"`
	IDToken     string `json:"id_token,omitempty" bson:"id_token,omitempty" validate:"omitempty,max=32768,printascii"`

	// Issuer-specific fields (credential issuance)
	AuthorizationDetails []openid4vci.AuthorizationDetailsParameter `json:"authorization_details,omitempty" bson:"authorization_details,omitempty"`
	RequestURI           string                                     `json:"request_uri,omitempty" bson:"request_uri,omitempty" validate:"omitempty,max=2048,printascii"`
	// RequestURIExpiresAt is the request_uri's own deadline; ExpiresAt is extended to the code's at /authorize.
	RequestURIExpiresAt     int64  `json:"request_uri_expires_at,omitempty" bson:"request_uri_expires_at,omitempty"`
	WalletURI               string `json:"redirect_url,omitempty" bson:"redirect_url,omitempty" validate:"omitempty,max=2048,printascii"`
	Consent                 bool   `json:"consent,omitempty" bson:"consent,omitempty"`
	AuthenticSource         string `json:"authentic_source,omitempty" bson:"authentic_source,omitempty" validate:"omitempty,max=128,printascii"`
	Scope                   string `json:"scope,omitempty" bson:"scope,omitempty" validate:"omitempty,max=128,printascii"`
	AuthenticSourcePersonID string `json:"authentic_source_person_id,omitempty" bson:"authentic_source_person_id,omitempty" validate:"omitempty,max=256,printascii"`
	AuthProvider            string `json:"auth_provider,omitempty" bson:"auth_provider,omitempty" validate:"omitempty,max=32,printascii"`
	DataSource              string `json:"data_source,omitempty" bson:"data_source,omitempty" validate:"omitempty,max=32,printascii"`
	RemoteName              string `json:"remote_name,omitempty" bson:"remote_name,omitempty" validate:"omitempty,max=128,printascii"`

	// ExternalAPI is set by PrepareIssuance and never put in the offer.
	ExternalAPI *ExternalAPIParams `json:"external_api,omitempty" bson:"external_api,omitempty" validate:"omitempty"`

	// DynamicParams holds key-value parameters bound directly from the PAR
	// caller's request body at flow initiation time (see PARRequest.DynamicParams
	// for why the name is misleading: nothing here verifies these actually
	// came from an authentic source business system). Used only for template
	// substitution in outgoing OIDC request parameters (e.g., acr_values,
	// claims) -- deliberately NOT used for issuance policy evaluation, which
	// is gated on OP-asserted claims instead.
	DynamicParams map[string]string `json:"dynamic_params,omitempty" bson:"dynamic_params,omitempty" validate:"omitempty,dive,keys,safe_key,endkeys,max=1024,printascii"`

	// Verifier-specific fields (presentation/RP flows)
	RedirectURI           string `json:"redirect_uri,omitempty" bson:"redirect_uri,omitempty" validate:"omitempty,max=2048,printascii"`
	ResponseType          string `json:"response_type,omitempty" bson:"response_type,omitempty" validate:"omitempty,max=32,printascii"`
	ResponseMode          string `json:"response_mode,omitempty" bson:"response_mode,omitempty" validate:"omitempty,max=32,printascii"`
	ShowCredentialDetails bool   `json:"show_credential_details,omitempty" bson:"show_credential_details,omitempty"`
	// WalletFollowsRedirect is set when the user leaves /authorize for a
	// same-device web wallet. ProcessDirectPost then returns redirect_uri so
	// the wallet can send the browser back to the RP. Cross-device flows
	// leave this false; the /authorize page poller performs the redirect.
	WalletFollowsRedirect bool           `json:"wallet_follows_redirect,omitempty" bson:"wallet_follows_redirect,omitempty"`
	CodeExpiresAt         int64          `json:"code_expires_at,omitempty" bson:"code_expires_at,omitempty"`                 // Unix timestamp
	AccessTokenExpiresAt  int64          `json:"access_token_expires_at,omitempty" bson:"access_token_expires_at,omitempty"` // Unix timestamp
	RefreshToken          string         `json:"refresh_token,omitempty" bson:"refresh_token,omitempty" validate:"omitempty,max=4096,printascii"`
	RefreshTokenExpiresAt int64          `json:"refresh_token_expires_at,omitempty" bson:"refresh_token_expires_at,omitempty"` // Unix timestamp
	VerifiedClaims        map[string]any `json:"verified_claims,omitempty" bson:"verified_claims,omitempty"`
	// PresentedScope is the credential scope of the presentation
	// VerifiedClaims came from, one of the presentation scope's from.
	PresentedScope         string `json:"presented_scope,omitempty" bson:"presented_scope,omitempty" validate:"omitempty,max=128,printascii"`
	VPToken                string `json:"vp_token,omitempty" bson:"vp_token,omitempty" validate:"omitempty,max=65536,printascii"`
	PresentationSubmission any    `json:"presentation_submission,omitempty" bson:"presentation_submission,omitempty"`

	// OpenID4VP fields (wallet interaction)
	EphemeralEncryptionKeyID string          `json:"ephemeral_encryption_key_id,omitempty" bson:"ephemeral_encryption_key_id,omitempty" validate:"omitempty,max=128,printascii"`
	VerifierResponseCode     string          `json:"verifier_response_code,omitempty" bson:"verifier_response_code,omitempty" validate:"omitempty,max=128,printascii"`
	RequestObjectID          string          `json:"request_object_id,omitempty" bson:"request_object_id,omitempty" validate:"omitempty,max=128,printascii"`
	RequestObjectNonce       string          `json:"request_object_nonce,omitempty" bson:"request_object_nonce,omitempty" validate:"omitempty,max=128,printascii"`
	DCQLQuery                *openid4vp.DCQL `json:"dcql_query,omitempty" bson:"dcql_query,omitempty"`
	// TransactionData holds the transaction_data entries exactly as sent in
	// the request: base64url strings, in request order. OpenID4VP 1.0
	// Appendix B hashes the string as received, so validation must use these
	// bytes and never a re-encoding of a decoded object.
	TransactionData []string `json:"transaction_data,omitempty" bson:"transaction_data,omitempty"`
	// TransactionDataResponseModes are the response_mode values the request
	// objects for this session were issued with. An EC TS12 KB-JWT echoes the
	// response_mode of the request, so it is checked against what was issued
	// at the time, not against whatever the receiving node is configured with
	// now.
	TransactionDataResponseModes []string `json:"transaction_data_response_modes,omitempty" bson:"transaction_data_response_modes,omitempty"`

	// DCQLQueryExact carries the same query as JSON text, which is the
	// only representation that keeps its numbers.
	//
	// BSON does not. The driver's json.Number encoder tries Int64 and
	// then Float64, so a req param beyond either - a decimal past float64
	// precision, an integer past int64 - is ROUNDED in the stored
	// document, and the replica that reads it back sends a different
	// request than the one that wrote it. A req param is an input to a
	// proof, so that is two systems computing different pseudonyms from
	// what reads as one configuration.
	//
	// Additive on purpose. Replacing dcql_query's representation would
	// have broken a rolling upgrade in BOTH directions: a new replica
	// cannot read an old document-valued query, and an old replica cannot
	// read a new string-valued one, so a session bouncing between
	// versions fails intermittently for as long as the rollout lasts.
	// Written alongside and preferred on read, neither direction fails -
	// an old replica ignores a field it does not model and keeps the
	// behaviour it already had, and a new one gets the exact copy
	// whenever there is one.
	//
	// What that does not give you is exactness DURING the rollout. The
	// store replaces whole documents - MongoStore.Update is a ReplaceOne -
	// so an old replica writing a session for any reason at all drops
	// this field simply by not having it, and a new replica reading that
	// session afterwards finds only the rounded dcql_query.
	//
	// Nothing on this side can prevent that: the field is discarded by a
	// binary built before it existed. What can be said is how far it
	// degrades, which is exactly as far as the behaviour every replica
	// had before this change - the rounded query - so no session is
	// worse off than it was. A deployment that needs a req param beyond
	// int64 or float64 to survive has to finish its rollout before
	// relying on it; until then exactness is best effort.
	//
	// Once every replica writes this, dcql_query can be dropped. That is
	// a separate change, and it needs the rollout to have finished - for
	// this reason as much as the obvious one.
	DCQLQueryExact string `json:"-" bson:"dcql_query_exact,omitempty"`
	// Error and ErrorDescription record an Authorization Error Response
	// the Wallet returned instead of a presentation - most often
	// access_denied, which OpenID4VP 1.0 section 8.5 defines as covering
	// a lack of End-User consent.
	//
	// Recorded rather than merely logged, because a declined request is
	// an OUTCOME. Without it the session has no terminal state at all:
	// /ui/completion reports pending until the cache evicts the context,
	// so the relying party waits for an answer the user already gave.
	//
	// ErrorDescription is the Wallet's own text and is bounded and
	// printable-checked like every other field here: it crosses from a
	// wallet into a verifier's UI.
	Error            string `json:"error,omitempty" bson:"error,omitempty" validate:"omitempty,max=64,printascii"`
	ErrorDescription string `json:"error_description,omitempty" bson:"error_description,omitempty" validate:"omitempty,max=512"`
	// ScopeQueryIDs maps a requested scope to the id of the DCQL credential
	// query that stands for it, for the scopes where the two differ.
	//
	// A wallet keys vp_token by query id, not by scope (OpenID4VP 1.0), and a
	// template names its queries whatever its author chose - the shipped PID
	// template asks for "eudi_pid" while the request uses scope "pid" - so
	// without this the verifier reads a key the wallet never sent.
	//
	// Only differing pairs are stored; an absent entry looks up directly.
	ScopeQueryIDs map[string]string                      `json:"scope_query_ids,omitempty" bson:"scope_query_ids,omitempty"`
	Validations   map[string][]openid4vp.ClaimValidation `json:"validations,omitempty" bson:"validations,omitempty" validate:"omitempty,dive,dive"`
	WalletID      string                                 `json:"wallet_id,omitempty" bson:"wallet_id,omitempty" validate:"omitempty,max=128,printascii"`
}

// Validate checks the AuthorizationContext against its struct validation tags.
func (a *AuthorizationContext) Validate() error {
	v := validator.New(validator.WithRequiredStructEnabled())
	v.RegisterTagNameFunc(func(fld reflect.StructField) string {
		name, _, _ := strings.Cut(fld.Tag.Get("json"), ",")
		if name == "-" {
			return ""
		}
		return name
	})
	if err := openid4vci.RegisterSafeKey(v); err != nil {
		return err
	}
	return v.Struct(a)
}
