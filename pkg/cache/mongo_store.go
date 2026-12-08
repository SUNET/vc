package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// MongoStore implements AuthContextStore using MongoDB as the backend.
// This enables horizontal scaling (HA) by sharing session state across instances.
type MongoStore struct {
	coll *mongo.Collection
}

// NewMongoStore creates a new MongoDB-backed authorization context store.
// It sets up the collection with required indexes including a TTL index for automatic expiration.
func NewMongoStore(ctx context.Context, client *mongo.Client, database, collection string, ttl time.Duration) (*MongoStore, error) {
	if client == nil {
		return nil, errors.New("mongo client cannot be nil")
	}

	coll := client.Database(database).Collection(collection)

	// Create indexes for efficient lookups
	indexes := []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "session_id", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
		{
			Keys:    bson.D{{Key: "request_uri", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "code", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "state", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "verifier_response_code", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "ephemeral_encryption_key_id", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "auth_session", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "issuer_state", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "request_object_id", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "token.access_token", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "access_token", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			Keys:    bson.D{{Key: "refresh_token", Value: 1}},
			Options: options.Index().SetSparse(true),
		},
		{
			// TTL index: MongoDB automatically deletes documents after the TTL expires.
			// Uses the created_at field as the reference timestamp.
			Keys:    bson.D{{Key: "created_at", Value: 1}},
			Options: options.Index().SetExpireAfterSeconds(int32(ttl.Seconds())),
		},
	}

	if err := ensureIndexes(ctx, coll, indexes, ttl); err != nil {
		return nil, fmt.Errorf("failed to create indexes: %w", err)
	}

	return &MongoStore{coll: coll}, nil
}

// Save stores an authorization context in MongoDB with sessionID as primary key.
// This is upsert semantics (matching MemoryStore.Save): a Save on an existing
// session_id replaces the stored document, so callers may use Save to persist
// completion markers / token updates on a previously-saved context without
// first calling Update.
func (s *MongoStore) Save(ctx context.Context, doc *AuthorizationContext) error {
	if doc == nil {
		return errors.New("document cannot be nil")
	}
	if doc.SessionID == "" {
		return errors.New("sessionID is required")
	}

	if err := doc.Validate(); err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}

	if doc.CreatedAt.IsZero() {
		doc.CreatedAt = time.Now()
	}

	_, err := s.coll.ReplaceOne(
		ctx,
		bson.M{"session_id": doc.SessionID},
		doc,
		options.Replace().SetUpsert(true),
	)
	if err != nil {
		return fmt.Errorf("failed to save auth context: %w", err)
	}

	return nil
}

// Create is an alias for Save.
func (s *MongoStore) Create(ctx context.Context, doc *AuthorizationContext) error {
	return s.Save(ctx, doc)
}

// Get retrieves an authorization context by query fields.
func (s *MongoStore) Get(ctx context.Context, query *AuthorizationContext) (*AuthorizationContext, error) {
	if query == nil {
		return nil, errors.New("query cannot be nil")
	}

	filter := s.buildFilter(query)
	if filter == nil {
		return nil, errors.New("query must have at least one search field")
	}

	var result AuthorizationContext
	err := s.coll.FindOne(ctx, filter).Decode(&result)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to get auth context: %w", err)
	}

	return &result, nil
}

// GetByID retrieves an authorization context by session ID.
func (s *MongoStore) GetByID(ctx context.Context, id string) (*AuthorizationContext, error) {
	if id == "" {
		return nil, errors.New("id cannot be empty")
	}

	var result AuthorizationContext
	err := s.coll.FindOne(ctx, bson.M{"session_id": id}).Decode(&result)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to get auth context by id: %w", err)
	}

	return &result, nil
}

// GetByAuthorizationCode retrieves an authorization context by authorization code.
func (s *MongoStore) GetByAuthorizationCode(ctx context.Context, code string) (*AuthorizationContext, error) {
	if code == "" {
		return nil, errors.New("code cannot be empty")
	}

	var result AuthorizationContext
	err := s.coll.FindOne(ctx, bson.M{"code": code}).Decode(&result)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to get auth context by code: %w", err)
	}

	return &result, nil
}

// GetByAccessToken retrieves an authorization context by access token.
func (s *MongoStore) GetByAccessToken(ctx context.Context, token string) (*AuthorizationContext, error) {
	if token == "" {
		return nil, errors.New("token cannot be empty")
	}

	filter := bson.M{
		"$or": bson.A{
			bson.M{"token.access_token": token},
			bson.M{"access_token": token},
		},
	}

	var result AuthorizationContext
	err := s.coll.FindOne(ctx, filter).Decode(&result)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to get auth context by access token: %w", err)
	}

	return &result, nil
}

// GetWithAccessToken retrieves an authorization context by access token (legacy method).
func (s *MongoStore) GetWithAccessToken(ctx context.Context, token string) (*AuthorizationContext, error) {
	return s.GetByAccessToken(ctx, token)
}

// Update updates an existing authorization context.
func (s *MongoStore) Update(ctx context.Context, doc *AuthorizationContext) error {
	if doc == nil {
		return errors.New("document cannot be nil")
	}
	if doc.SessionID == "" {
		return errors.New("sessionID is required")
	}

	if err := doc.Validate(); err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}

	result, err := s.coll.ReplaceOne(ctx, bson.M{"session_id": doc.SessionID}, doc)
	if err != nil {
		return fmt.Errorf("failed to update auth context: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}

	return nil
}

// SetDisplayPreferences sets only the preference fields. See
// AuthContextStore.SetDisplayPreferences.
//
// A $set of two fields rather than a ReplaceOne of the whole document: the
// caller's copy was read before the user had decided anything, and replacing
// with it would put the session back the way it was found, outcome and all.
func (s *MongoStore) SetDisplayPreferences(ctx context.Context, sessionID string, showCredentialDetails bool, walletFollowsRedirect *bool) error {
	if sessionID == "" {
		return errors.New("sessionID is required")
	}

	set := bson.M{"show_credential_details": showCredentialDetails}
	if walletFollowsRedirect != nil {
		set["wallet_follows_redirect"] = *walletFollowsRedirect
	}

	result, err := s.coll.UpdateOne(ctx, bson.M{"session_id": sessionID}, bson.M{"$set": set})
	if err != nil {
		return fmt.Errorf("failed to set display preferences: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}
	return nil
}

// Delete removes an authorization context by session ID.
func (s *MongoStore) Delete(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("id cannot be empty")
	}

	_, err := s.coll.DeleteOne(ctx, bson.M{"session_id": id})
	if err != nil {
		return fmt.Errorf("failed to delete auth context: %w", err)
	}

	return nil
}

// ForfeitAuthorizationCode marks an authorization code as used.
func (s *MongoStore) ForfeitAuthorizationCode(ctx context.Context, query *AuthorizationContext) (*AuthorizationContext, error) {
	if query == nil {
		return nil, errors.New("query cannot be nil")
	}

	filter := s.buildFilter(query)
	if filter == nil {
		return nil, errors.New("query must have code or request_uri")
	}

	// First, find the document and check if already forfeited
	var doc AuthorizationContext
	err := s.coll.FindOne(ctx, filter).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to find auth context: %w", err)
	}

	if doc.Forfeited {
		return nil, errors.New("authorization code already forfeited")
	}

	// Use findOneAndUpdate with a condition to prevent race conditions
	update := bson.M{"$set": bson.M{"forfeited": true}}
	notForfeited := bson.M{"forfeited": bson.M{"$ne": true}}

	// Combine original filter with not-forfeited condition
	atomicFilter := bson.M{"$and": bson.A{filter, notForfeited}}

	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)
	var result AuthorizationContext
	err = s.coll.FindOneAndUpdate(ctx, atomicFilter, update, opts).Decode(&result)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, errors.New("authorization code already forfeited")
		}
		return nil, fmt.Errorf("failed to forfeit authorization code: %w", err)
	}

	return &result, nil
}

// MarkCodeAsForfeited marks an authorization code as forfeited by session ID.
func (s *MongoStore) MarkCodeAsForfeited(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("id cannot be empty")
	}

	result, err := s.coll.UpdateOne(
		ctx,
		bson.M{"session_id": id, "forfeited": bson.M{"$ne": true}},
		bson.M{"$set": bson.M{"forfeited": true}},
	)
	if err != nil {
		return fmt.Errorf("failed to mark code as forfeited: %w", err)
	}
	if result.MatchedCount == 0 {
		// Distinguish "not found" from "already forfeited"
		count, countErr := s.coll.CountDocuments(ctx, bson.M{"session_id": id})
		if countErr != nil || count == 0 {
			return ErrNoDocuments
		}
		return errors.New("authorization code already forfeited")
	}

	return nil
}

// RedeemPreAuthorizedCode allows a pre-authorized code to be redeemed by multiple
// distinct clients (identified by DPoP thumbprint). Uses an atomic FindOneAndUpdate
// with $addToSet and a condition that the thumbprint is not already present.
// The $expr size guard is enforced atomically within the single-document
// FindOneAndUpdate operation, so the max-redeemer bound is strict.
func (s *MongoStore) RedeemPreAuthorizedCode(ctx context.Context, code, dpopThumbprint string) (*AuthorizationContext, error) {
	if code == "" {
		return nil, errors.New("code cannot be empty")
	}
	if dpopThumbprint == "" {
		return nil, errors.New("dpop thumbprint is required for pre-authorized code redemption")
	}
	if len(dpopThumbprint) > 128 {
		return nil, errors.New("dpop thumbprint exceeds maximum length")
	}

	filter := bson.M{
		"code":        code,
		"forfeited":   bson.M{"$ne": true},
		"redeemed_by": bson.M{"$ne": dpopThumbprint},
		// Enforce max redeemers atomically: reject if already at the cap
		"$expr": bson.M{
			"$lt": bson.A{
				bson.M{"$size": bson.M{"$ifNull": bson.A{"$redeemed_by", bson.A{}}}},
				MaxPreAuthRedeemers,
			},
		},
	}

	update := bson.M{"$addToSet": bson.M{"redeemed_by": dpopThumbprint}}
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)

	var result AuthorizationContext
	err := s.coll.FindOneAndUpdate(ctx, filter, update, opts).Decode(&result)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			// Distinguish: code not found, forfeited, already-redeemed, or max reached
			var existing AuthorizationContext
			findErr := s.coll.FindOne(ctx, bson.M{"code": code}).Decode(&existing)
			if findErr != nil {
				if errors.Is(findErr, mongo.ErrNoDocuments) {
					return nil, ErrNoDocuments
				}
				return nil, fmt.Errorf("failed to look up pre-authorized code: %w", findErr)
			}
			if existing.Forfeited {
				return nil, errors.New("pre-authorized code has been forfeited")
			}
			if slices.Contains(existing.RedeemedBy, dpopThumbprint) {
				return nil, errors.New("pre-authorized code already redeemed by this client")
			}
			if len(existing.RedeemedBy) >= MaxPreAuthRedeemers {
				return nil, errors.New("pre-authorized code has reached the maximum number of redemptions")
			}
		}
		return nil, fmt.Errorf("failed to redeem pre-authorized code: %w", err)
	}

	return &result, nil
}

// ConsumeTXCodeAttempt atomically records a tx_code attempt on a
// pre-authorized code. The filter enforces the attempt budget in a single
// FindOneAndUpdate so concurrent guesses cannot exceed the cap; when the
// budget is exhausted the code is forfeited in a follow-up write and
// ErrTXCodeAttemptsExceeded is returned.
func (s *MongoStore) ConsumeTXCodeAttempt(ctx context.Context, code string) (*AuthorizationContext, error) {
	if code == "" {
		return nil, errors.New("code cannot be empty")
	}

	filter := bson.M{
		"code":      code,
		"forfeited": bson.M{"$ne": true},
		// tx_code_attempts is omitempty, so it may be absent on new docs;
		// treat missing as 0 for the cap check.
		"$expr": bson.M{
			"$lt": bson.A{
				bson.M{"$ifNull": bson.A{"$tx_code_attempts", 0}},
				MaxTXCodeAttempts,
			},
		},
	}
	update := bson.M{"$inc": bson.M{"tx_code_attempts": 1}}
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)

	var result AuthorizationContext
	err := s.coll.FindOneAndUpdate(ctx, filter, update, opts).Decode(&result)
	if err == nil {
		return &result, nil
	}
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return nil, fmt.Errorf("failed to record tx_code attempt: %w", err)
	}

	var existing AuthorizationContext
	findErr := s.coll.FindOne(ctx, bson.M{"code": code}).Decode(&existing)
	if findErr != nil {
		if errors.Is(findErr, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to look up pre-authorized code: %w", findErr)
	}
	if existing.Forfeited {
		return nil, errors.New("pre-authorized code has been forfeited")
	}
	if existing.TXCodeAttempts >= MaxTXCodeAttempts {
		_, upErr := s.coll.UpdateOne(ctx,
			bson.M{"code": code, "forfeited": bson.M{"$ne": true}},
			bson.M{"$set": bson.M{"forfeited": true}},
		)
		if upErr != nil {
			return nil, fmt.Errorf("failed to forfeit pre-authorized code after tx_code lockout: %w", upErr)
		}
		return nil, ErrTXCodeAttemptsExceeded
	}
	return nil, fmt.Errorf("failed to record tx_code attempt: %w", err)
}

// Consent marks an authorization context as consented.
func (s *MongoStore) Consent(ctx context.Context, query *AuthorizationContext) error {
	if query == nil || query.RequestURI == "" {
		return errors.New("request_uri cannot be empty")
	}

	result, err := s.coll.UpdateOne(
		ctx,
		bson.M{"request_uri": query.RequestURI},
		bson.M{"$set": bson.M{"consent": true}},
	)
	if err != nil {
		return fmt.Errorf("failed to set consent: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}

	return nil
}

// ExtendExpiry moves the expiry of the context request_uri names out to
// expiresAt. See AuthContextStore.ExtendExpiry.
//
// The $max operator is what makes this never shorten, and makes it safe
// against a concurrent writer: whichever of the two deadlines is later is
// the one that survives, whatever order the updates arrive in.
//
// The TTL index on created_at is untouched by design - it is the physical
// bound this deadline has to stay inside, not something to push out.
func (s *MongoStore) ExtendExpiry(ctx context.Context, query *AuthorizationContext, expiresAt int64) error {
	if query == nil {
		return errors.New("query cannot be nil")
	}
	filter := s.buildFilter(query)
	if filter == nil {
		return errors.New("no searchable field set on the query")
	}

	result, err := s.coll.UpdateOne(
		ctx,
		filter,
		bson.M{"$max": bson.M{"expires_at": expiresAt}},
	)
	if err != nil {
		return fmt.Errorf("failed to extend expiry: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}

	return nil
}

// AddToken adds a token to an authorization context identified by code.
func (s *MongoStore) AddToken(ctx context.Context, code string, token *Token) error {
	if code == "" {
		return errors.New("code cannot be empty")
	}

	result, err := s.coll.UpdateOne(
		ctx,
		bson.M{"code": code},
		bson.M{"$set": bson.M{"token": token}},
	)
	if err != nil {
		return fmt.Errorf("failed to add token: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}

	return nil
}

// GetByRefreshToken retrieves an authorization context by refresh token.
func (s *MongoStore) GetByRefreshToken(ctx context.Context, refreshToken string) (*AuthorizationContext, error) {
	if refreshToken == "" {
		return nil, errors.New("refresh_token cannot be empty")
	}

	var doc AuthorizationContext
	err := s.coll.FindOne(ctx, bson.M{"refresh_token": refreshToken}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to get auth context by refresh token: %w", err)
	}

	return &doc, nil
}

// RotateRefreshToken atomically replaces oldToken with the fields in updated,
// but only if the document still holds oldToken. Uses a filter on both
// session_id and refresh_token so a concurrent rotation deterministically fails.
func (s *MongoStore) RotateRefreshToken(ctx context.Context, oldToken string, updated *AuthorizationContext) error {
	if oldToken == "" {
		return errors.New("old refresh token cannot be empty")
	}
	if updated == nil || updated.SessionID == "" {
		return errors.New("updated document with session_id is required")
	}

	result, err := s.coll.ReplaceOne(
		ctx,
		bson.M{
			"session_id":    updated.SessionID,
			"refresh_token": oldToken,
		},
		updated,
	)
	if err != nil {
		return fmt.Errorf("failed to rotate refresh token: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}

	return nil
}

// SetAuthenticSource sets the authentic source for an authorization context.
func (s *MongoStore) SetAuthenticSource(ctx context.Context, query *AuthorizationContext, authenticSource string) error {
	if authenticSource == "" {
		return errors.New("authentic source cannot be empty")
	}
	if query == nil || query.SessionID == "" {
		return errors.New("session_id cannot be empty")
	}

	result, err := s.coll.UpdateOne(
		ctx,
		bson.M{"session_id": query.SessionID},
		bson.M{"$set": bson.M{"authentic_source": authenticSource}},
	)
	if err != nil {
		return fmt.Errorf("failed to set authentic source: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}

	return nil
}

// SetAuthenticSourcePersonID sets the person's id at the authentic source on an authorization context.
func (s *MongoStore) SetAuthenticSourcePersonID(ctx context.Context, query *AuthorizationContext, authenticSourcePersonID string) error {
	if authenticSourcePersonID == "" {
		return errors.New("authentic_source_person_id cannot be empty")
	}
	if query == nil || query.SessionID == "" {
		return errors.New("session_id cannot be empty")
	}

	result, err := s.coll.UpdateOne(
		ctx,
		bson.M{"session_id": query.SessionID},
		bson.M{"$set": bson.M{"authentic_source_person_id": authenticSourcePersonID}},
	)
	if err != nil {
		return fmt.Errorf("failed to set authentic_source_person_id: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}

	return nil
}

// buildFilter constructs a MongoDB filter from an AuthorizationContext query.
// Returns nil if no searchable fields are set.
func (s *MongoStore) buildFilter(query *AuthorizationContext) bson.M {
	if query.SessionID != "" {
		return bson.M{"session_id": query.SessionID}
	}
	if query.RequestURI != "" {
		return bson.M{"request_uri": query.RequestURI}
	}
	if query.Code != "" {
		return bson.M{"code": query.Code}
	}
	if query.State != "" {
		return bson.M{"state": query.State}
	}
	if query.VerifierResponseCode != "" {
		return bson.M{"verifier_response_code": query.VerifierResponseCode}
	}
	if query.EphemeralEncryptionKeyID != "" {
		return bson.M{"ephemeral_encryption_key_id": query.EphemeralEncryptionKeyID}
	}
	if query.RequestObjectID != "" {
		return bson.M{"request_object_id": query.RequestObjectID}
	}
	if query.IssuerState != "" {
		return bson.M{"issuer_state": query.IssuerState}
	}
	if query.AuthSession != "" {
		return bson.M{"auth_session": query.AuthSession}
	}
	return nil
}

// mongoUnset is the update operator that removes a field, which is how
// every one-shot handle in this store is consumed.
const mongoUnset = "$unset"

// GetSnapshot resolves a context the way Get does. See
// AuthContextStore.GetSnapshot.
//
// For this store the two are already the same thing: every read decodes
// BSON into a fresh struct, so a Mongo caller has never shared a document
// with anyone. The method exists so the two backends present one contract
// and a caller does not have to know which it is talking to.
func (s *MongoStore) GetSnapshot(ctx context.Context, query *AuthorizationContext) (*AuthorizationContext, error) {
	return s.Get(ctx, query)
}

// ClaimAuthSession atomically takes the Interactive Authorization handle off
// the context it names. See AuthContextStore.ClaimAuthSession.
//
// One FindOneAndUpdate, returning the document as it was BEFORE the unset,
// so the caller still sees the DPoP thumbprint the exchange is bound to.
// The filter matching the handle is what makes it one-shot: the second
// request to arrive matches nothing, because the first has already removed
// the field it filters on.
//
// Replacing the whole document with Update could not do this - two requests
// that both read the context would both write it, and both would proceed.
func (s *MongoStore) ClaimAuthSession(ctx context.Context, authSession string) (*AuthorizationContext, error) {
	if authSession == "" {
		return nil, errors.New("authSession cannot be empty")
	}

	filter := bson.M{"auth_session": authSession}
	// Only the handle. The thumbprint is the binding the authorization
	// code inherits - see the memory store's note.
	update := bson.M{mongoUnset: bson.M{"auth_session": ""}}

	opts := options.FindOneAndUpdate().SetReturnDocument(options.Before)
	var claimed AuthorizationContext
	if err := s.coll.FindOneAndUpdate(ctx, filter, update, opts).Decode(&claimed); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to claim auth_session: %w", err)
	}

	// Before-image, so the decoded document still carries the handle.
	// Cleared for the same reason the memory store clears it: a caller that
	// persists this document would write the handle back - see the note
	// there.
	claimed.AuthSession = ""

	return &claimed, nil
}

// ClaimOutcome records a final outcome on a still-unanswered session.
// See AuthContextStore.ClaimOutcome.
//
// The filter is the check: one FindOneAndReplace on a session whose stored
// status is not terminal and which carries no verifier response code. A
// second caller matches nothing and is told it lost, with no document
// written - which is the behaviour a read-then-Save could not give,
// because between the read and the save the other request has already
// replaced the document.
func (s *MongoStore) ClaimOutcome(ctx context.Context, doc *AuthorizationContext) (bool, error) {
	if doc == nil || doc.SessionID == "" {
		return false, errors.New("document with session_id is required")
	}
	if err := doc.Validate(); err != nil {
		return false, fmt.Errorf("validation failed: %w", err)
	}

	terminal := bson.A{}
	for _, status := range []SessionStatus{
		SessionStatusCodeIssued, SessionStatusTokenIssued,
		SessionStatusCompleted, SessionStatusError, SessionStatusExpired,
	} {
		terminal = append(terminal, status)
	}

	// omitempty means a session with no response code has no such field
	// at all, so "unset or empty" is both halves of the $in.
	filter := bson.M{
		"session_id":             doc.SessionID,
		"status":                 bson.M{"$nin": terminal},
		"verifier_response_code": bson.M{"$in": bson.A{nil, ""}},
	}

	// A replace would carry the caller's copy of the DISPLAY PREFERENCES
	// too, and that copy is old.
	//
	// The caller read this context before credential verification ran,
	// and verification takes as long as it takes. The browser posts the
	// preference on its way to the wallet without awaiting the response
	// (see wallet-handoff.js), so the write can land inside that window
	// - and a wholesale replace then puts the session back the way it
	// was found. For wallet_follows_redirect that is a same-device
	// presentation that completes and then dead-ends instead of
	// redirecting; for show_credential_details it is the user's choice
	// quietly reverting.
	//
	// So: replace everything the claim brings, then merge the STORED
	// preferences back over it, in one update. $literal keeps the
	// replacement a document rather than an expression - without it a
	// wallet-supplied error_description beginning with "$" would be read
	// as a field path - and $ifNull normalises the omitempty absence of
	// a false to an explicit false, so the merge carries a preference
	// that was turned OFF as faithfully as one turned on.
	replacement, err := bson.Marshal(doc)
	if err != nil {
		return false, fmt.Errorf("failed to claim the session outcome: encoding the outcome: %w", err)
	}
	var replacementDoc bson.D
	if err := bson.Unmarshal(replacement, &replacementDoc); err != nil {
		return false, fmt.Errorf("failed to claim the session outcome: encoding the outcome: %w", err)
	}

	update := mongo.Pipeline{bson.D{{Key: "$replaceWith", Value: bson.D{{Key: "$mergeObjects", Value: bson.A{
		bson.D{{Key: "$literal", Value: replacementDoc}},
		bson.D{
			{Key: "_id", Value: "$_id"},
			{Key: "show_credential_details", Value: bson.D{{Key: "$ifNull", Value: bson.A{"$show_credential_details", false}}}},
			{Key: "wallet_follows_redirect", Value: bson.D{{Key: "$ifNull", Value: bson.A{"$wallet_follows_redirect", false}}}},
		},
	}}}}}}

	// After-image, so the caller is told what was COMMITTED and the
	// redirect decision it makes next reads the preference that won
	// rather than the one it brought. The memory store does the same.
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)
	var committed AuthorizationContext
	err = s.coll.FindOneAndUpdate(ctx, filter, update, opts).Decode(&committed)
	switch {
	case errors.Is(err, mongo.ErrNoDocuments):
		// Either the session is gone or it already has an outcome. Both
		// mean this caller did not record one, which is what it needs to
		// know; the caller re-reads if it needs to tell them apart.
		return false, nil
	case err != nil:
		return false, fmt.Errorf("failed to claim the session outcome: %w", err)
	}
	*doc = committed
	return true, nil
}

// ClaimIssuerState atomically replaces the issuer-initiated handle with the
// exchange that claims it. See AuthContextStore.ClaimIssuerState.
//
// One FindOneAndReplace filtered on the handle. The filter is what makes
// it one-shot - the second request to arrive matches nothing, because the
// replacement no longer carries the field it filters on - and replacing
// rather than unsetting is what makes the claim and the opened exchange a
// single write, so there is no outcome in which the issuance has lost its
// issuer_state without having gained an auth_session.
func (s *MongoStore) ClaimIssuerState(ctx context.Context, issuerState string, opened *AuthorizationContext) (*AuthorizationContext, error) {
	if issuerState == "" {
		return nil, errors.New("issuerState cannot be empty")
	}
	if opened == nil || opened.SessionID == "" {
		return nil, errors.New("opened document with session_id is required")
	}

	replacement := *opened
	replacement.IssuerState = ""
	if err := replacement.Validate(); err != nil {
		return nil, fmt.Errorf("validation failed: %w", err)
	}

	filter := bson.M{"issuer_state": issuerState, "session_id": opened.SessionID}

	opts := options.FindOneAndReplace().SetReturnDocument(options.After)
	var claimed AuthorizationContext
	if err := s.coll.FindOneAndReplace(ctx, filter, replacement, opts).Decode(&claimed); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to claim issuer_state: %w", err)
	}

	return &claimed, nil
}

// ResumeIssuerState claims the issuer-initiated handle and writes the
// resumed exchange in one FindOneAndUpdate. See
// AuthContextStore.ResumeIssuerState.
//
// The $unset that consumes the handle and the $set that records the
// exchange are one update on one document, so the two cannot come apart:
// either the filter still matches and both apply, or neither does. The
// document is returned After the write because that is the state the
// caller answers from.
func (s *MongoStore) ResumeIssuerState(ctx context.Context, issuerState string, resume *IssuerStateResume) (*AuthorizationContext, error) {
	if issuerState == "" {
		return nil, errors.New("issuerState cannot be empty")
	}
	if resume == nil {
		return nil, errors.New("resume cannot be nil")
	}

	filter := bson.M{"issuer_state": issuerState}
	unset := bson.M{"issuer_state": ""}

	// Field for field what IssuerStateResume.applyTo writes in the
	// memory store; the two have to stay in step or an issuance
	// resumes differently depending on which backend is configured.
	set := bson.M{
		"auth_session":                 resume.AuthSession,
		"auth_session_dpop_thumbprint": resume.AuthSessionDPoPThumbprint,
		"wallet_client_id":             resume.WalletClientID,
		"redirect_url":                 resume.WalletURI,
		"code_challenge":               resume.CodeChallenge,
		"code_challenge_method":        resume.CodeChallengeMethod,
		"dcql_query":                   resume.DCQLQuery,
		"ephemeral_encryption_key_id":  resume.EphemeralEncryptionKeyID,
		"expires_at":                   resume.ExpiresAt,
		"created_at":                   resume.CreatedAt,
	}

	// The query is stored twice and both copies move together.
	//
	// MarshalBSON writes dcql_query_exact beside dcql_query and
	// UnmarshalBSON PREFERS it, so an update that moved only the
	// document form would leave the exact copy the prepared issuance
	// wrote sitting there - and the resumed context, which is decoded
	// from the document this update returns, would come back carrying
	// the query the resume had just replaced. Writing the text here is
	// also what keeps the resumed query's numbers: the $set value goes
	// through the same BSON encoder that rounds a req param beyond
	// int64 or float64.
	if resume.DCQLQuery != nil {
		encoded, err := json.Marshal(resume.DCQLQuery)
		if err != nil {
			return nil, fmt.Errorf("failed to resume issuer_state: encoding the dcql query: %w", err)
		}
		set["dcql_query_exact"] = string(encoded)
	} else {
		// Removed, not left behind. A resume that carries no query is a
		// resume to no query, and an exact copy that outlived it would
		// be read back in preference to the absence.
		unset["dcql_query_exact"] = ""
	}

	// And a req param BSON cannot hold at all must not take the resume
	// down with it.
	//
	// The $set above carries the structured copy, so the driver encodes
	// it when the update is sent - and a literal past int64 and float64
	// both, 1e400 say, fails that encoder. Without this the whole
	// update is rejected and the issuance cannot resume, which is the
	// case the exact copy was added to survive: MarshalBSON already
	// drops the legacy document-valued copy and keeps the text (see
	// authcontext_bson.go), and an update that did not do the same
	// would make a prepared session resumable only until someone
	// configured such a param.
	//
	// Dropped rather than approximated, for the reason given there:
	// BSON would take the value as +Inf, and an old replica reading
	// that would compute a pseudonym from a number nobody configured.
	// Unset, not merely left out, because the prepared query's legacy
	// copy is still in the document and would otherwise outlive the
	// query it belongs to.
	if _, err := bson.Marshal(set); err != nil {
		if resume.DCQLQuery == nil {
			return nil, fmt.Errorf("failed to resume issuer_state: encoding the update: %w", err)
		}
		delete(set, "dcql_query")
		if _, retryErr := bson.Marshal(set); retryErr != nil {
			// The query was not the cause. Report what actually failed.
			return nil, fmt.Errorf("failed to resume issuer_state: encoding the update: %w", err)
		}
		unset["dcql_query"] = ""
	}

	update := bson.M{mongoUnset: unset, "$set": set}

	opts := options.FindOneAndUpdate().SetReturnDocument(options.After)
	var resumed AuthorizationContext
	if err := s.coll.FindOneAndUpdate(ctx, filter, update, opts).Decode(&resumed); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrNoDocuments
		}
		return nil, fmt.Errorf("failed to resume issuer_state: %w", err)
	}

	return &resumed, nil
}

// SetAuthProvider records the provider and credential source on a context.
//
// A targeted $set, not a ReplaceOne. See AuthContextStore.SetAuthProvider:
// replacing the document would also write back the expires_at the caller
// read a moment earlier, which is how a slower /authorize could undo a
// faster one's ExtendExpiry and shorten a deadline that only ever extends.
func (s *MongoStore) SetAuthProvider(ctx context.Context, sessionID string, fields AuthProviderFields) error {
	if sessionID == "" {
		return errors.New("sessionID is required")
	}

	result, err := s.coll.UpdateOne(
		ctx,
		bson.M{"session_id": sessionID},
		bson.M{"$set": bson.M{
			"auth_provider":    fields.AuthProvider,
			"data_source":      fields.DataSource,
			"remote_name":      fields.RemoteName,
			"authentic_source": fields.AuthenticSource,
		}},
	)
	if err != nil {
		return fmt.Errorf("failed to set auth provider: %w", err)
	}
	if result.MatchedCount == 0 {
		return ErrNoDocuments
	}

	return nil
}
