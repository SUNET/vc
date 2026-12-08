package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SUNET/vc/pkg/openid4vp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMemoryStoreImplementsInterface verifies the MemoryStore satisfies AuthContextStore.
func TestMemoryStoreImplementsInterface(t *testing.T) {
	var store AuthContextStore = NewMemoryStore(5 * time.Minute)
	require.NotNil(t, store)
}

// TestMemoryStoreSaveAnchorsCreatedAt: the retention cap in codeDeadlineWithin
// is a no-op on a zero CreatedAt, so Save must set it and a re-save keep it.
func TestMemoryStoreSaveAnchorsCreatedAt(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(5 * time.Minute)

	require.NoError(t, store.Save(ctx, &AuthorizationContext{SessionID: "anchor-1"}))
	first, err := store.GetByID(ctx, "anchor-1")
	require.NoError(t, err)
	require.False(t, first.CreatedAt.IsZero(), "Save must set CreatedAt")
	anchor := first.CreatedAt

	time.Sleep(10 * time.Millisecond)
	require.NoError(t, store.Save(ctx, &AuthorizationContext{SessionID: "anchor-1", Code: "c"}))
	second, err := store.GetByID(ctx, "anchor-1")
	require.NoError(t, err)
	assert.Equal(t, anchor, second.CreatedAt, "a re-save must keep the original anchor")
}

// runAuthContextStoreRetentionTests is the rule both backends must meet: a
// context is kept until CreatedAt + the store's ttl, and neither reading nor
// writing it moves that. MongoStore gets it from a TTL index on created_at;
// MemoryStore has to be built to the same rule or the two deployments answer
// "is this still here?" differently. ttl is the retention the store was built with.
func runAuthContextStoreRetentionTests(t *testing.T, store AuthContextStore, ttl time.Duration) {
	t.Helper()
	ctx := context.Background()

	t.Run("a context created in the past expires at CreatedAt plus ttl", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID: "retention-past",
			CreatedAt: time.Now().Add(-(ttl - 2*time.Second)),
		}))
		_, err := store.GetByID(ctx, "retention-past")
		require.NoError(t, err, "still within its retention")

		require.Eventually(t, func() bool {
			_, err := store.GetByID(ctx, "retention-past")
			return err != nil
		}, 15*time.Second, 250*time.Millisecond, "kept past CreatedAt + ttl")
	})

	t.Run("reads do not extend it", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID: "retention-read",
			CreatedAt: time.Now().Add(-(ttl - 3*time.Second)),
		}))
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := store.GetByID(ctx, "retention-read"); err != nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatal("polling kept the context alive past CreatedAt + ttl")
	})

	t.Run("a write does not restart the countdown", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID: "retention-write",
			CreatedAt: time.Now().Add(-(ttl - 3*time.Second)),
		}))
		doc, err := store.GetByID(ctx, "retention-write")
		require.NoError(t, err)
		doc.Consent = true
		require.NoError(t, store.Update(ctx, doc))

		require.Eventually(t, func() bool {
			_, err := store.GetByID(ctx, "retention-write")
			return err != nil
		}, 15*time.Second, 250*time.Millisecond, "an Update restarted the lifetime")
	})

}

// TestInterfaceContract_Memory runs the shared contract tests against the MemoryStore.
func TestInterfaceContract_Memory(t *testing.T) {
	store := NewMemoryStore(5 * time.Minute)
	runAuthContextStoreContractTests(t, store)
}

// runAuthContextStoreContractTests tests the contract that all AuthContextStore
// implementations must satisfy. This enables reuse for both memory and mongo backends.
func runAuthContextStoreContractTests(t *testing.T, store AuthContextStore) {
	t.Helper()
	ctx := context.Background()

	t.Run("SaveAndGetByID", func(t *testing.T) {
		doc := &AuthorizationContext{
			SessionID:  "contract-session-1",
			RequestURI: "https://example.com/req1",
			Code:       "code-1",
			State:      "state-1",
		}
		require.NoError(t, store.Save(ctx, doc))

		result, err := store.GetByID(ctx, "contract-session-1")
		require.NoError(t, err)
		assert.Equal(t, "contract-session-1", result.SessionID)
		assert.Equal(t, "code-1", result.Code)
	})

	t.Run("GetByCode", func(t *testing.T) {
		result, err := store.GetByAuthorizationCode(ctx, "code-1")
		require.NoError(t, err)
		assert.Equal(t, "contract-session-1", result.SessionID)
	})

	t.Run("IssuanceIDRoundTrip", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:  "contract-issuance-id-1",
			IssuanceID: "contract-issuance-id",
		}))

		result, err := store.GetByID(ctx, "contract-issuance-id-1")
		require.NoError(t, err)
		assert.Equal(t, "contract-issuance-id", result.IssuanceID)
	})

	t.Run("GetSnapshotIsolatesTheCallerAndGetDoesNot", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID: "contract-snapshot-1",
			State:     "contract-snapshot-state",
			Code:      "contract-snapshot-code",
		}))
		query := &AuthorizationContext{State: "contract-snapshot-state"}

		// GetSnapshot is for readers. What it returns is the caller's,
		// so the store cannot be changed by assigning to it - and, the
		// point of the method, reading it cannot race with a concurrent
		// claim mutating the stored document.
		snapshot, err := store.GetSnapshot(ctx, query)
		require.NoError(t, err)
		snapshot.AuthenticSourcePersonID = "scribbled-on"

		after, err := store.GetSnapshot(ctx, query)
		require.NoError(t, err)
		assert.Empty(t, after.AuthenticSourcePersonID, "a snapshot must not be a handle on the store")

		// Get is for read-modify-Update, and must keep working that way:
		// handing those callers a snapshot would turn their Update into a
		// lost update against anything the store changed in between.
		live, err := store.Get(ctx, query)
		require.NoError(t, err)
		live.AuthenticSourcePersonID = "written-back"
		require.NoError(t, store.Update(ctx, live))

		persisted, err := store.GetSnapshot(ctx, query)
		require.NoError(t, err)
		assert.Equal(t, "written-back", persisted.AuthenticSourcePersonID)
	})

	t.Run("ResumeIssuerState", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:   "contract-resume-1",
			IssuerState: "contract-issuer-state-1",
			Scopes:      []string{"pid"},
		}))

		resumed, err := store.ResumeIssuerState(ctx, "contract-issuer-state-1", &IssuerStateResume{
			AuthSession:               "contract-auth-session-1",
			AuthSessionDPoPThumbprint: "contract-thumbprint",
			WalletClientID:            "wallet-1",
			CodeChallenge:             "contract-challenge",
			CodeChallengeMethod:       "S256",
			ExpiresAt:                 time.Now().Add(time.Hour).Unix(),
			CreatedAt:                 time.Now(),
		})
		require.NoError(t, err)

		// One operation: the handle is gone AND the exchange is written.
		// Observing one without the other is the window this method
		// exists to close.
		assert.Empty(t, resumed.IssuerState)
		assert.Equal(t, "contract-auth-session-1", resumed.AuthSession)
		assert.Equal(t, "contract-thumbprint", resumed.AuthSessionDPoPThumbprint)
		assert.Equal(t, "wallet-1", resumed.WalletClientID)
		assert.Equal(t, []string{"pid"}, resumed.Scopes, "the prepared issuance survives the resume")

		stored, err := store.Get(ctx, &AuthorizationContext{AuthSession: "contract-auth-session-1"})
		require.NoError(t, err)
		assert.Equal(t, "contract-resume-1", stored.SessionID)

		// And it is one-shot, for the same reason ClaimIssuerState is:
		// two wallets scanning one offer must yield exactly one winner.
		second, err := store.ResumeIssuerState(ctx, "contract-issuer-state-1", &IssuerStateResume{
			AuthSession: "contract-auth-session-2",
		})
		require.ErrorIs(t, err, ErrNoDocuments)
		assert.Nil(t, second)
	})

	// An outcome is claimed once, on both backends.
	//
	// In Mongo the check is a filter and in memory it is a branch under the
	// lock, so the two can agree in the unit tests and still disagree on the
	// cases that only a document store has - above all an omitted field: a
	// session that never had a response code has no verifier_response_code
	// MEMBER, not an empty one, and a predicate written for "" alone would
	// match nothing and refuse every first claim.
	t.Run("ClaimOutcome", func(t *testing.T) {
		open := func(t *testing.T, sessionID, state string) {
			t.Helper()
			require.NoError(t, store.Save(ctx, &AuthorizationContext{
				SessionID: sessionID,
				State:     state,
				Status:    SessionStatusAwaitingPresentation,
			}))
			// Never written, so in a document store it is absent rather
			// than empty. This is the shape the first claim has to match.
			stored, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: sessionID})
			require.NoError(t, err)
			require.Empty(t, stored.VerifierResponseCode)
			require.False(t, HasOutcome(stored), "the premise: nothing has answered yet")
		}

		t.Run("an unanswered session admits the first claim", func(t *testing.T) {
			open(t, "contract-outcome-1", "contract-outcome-state-1")

			won, err := store.ClaimOutcome(ctx, &AuthorizationContext{
				SessionID:            "contract-outcome-1",
				State:                "contract-outcome-state-1",
				Status:               SessionStatusCompleted,
				VerifierResponseCode: "contract-response-1",
			})
			require.NoError(t, err)
			assert.True(t, won, "a session with no outcome must admit one")

			stored, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-1"})
			require.NoError(t, err)
			assert.Equal(t, SessionStatusCompleted, stored.Status)
			assert.Equal(t, "contract-response-1", stored.VerifierResponseCode)

			// And the second is told it lost, without changing anything.
			won, err = store.ClaimOutcome(ctx, &AuthorizationContext{
				SessionID: "contract-outcome-1",
				State:     "contract-outcome-state-1",
				Status:    SessionStatusError,
				Error:     "access_denied",
			})
			require.NoError(t, err)
			assert.False(t, won, "a session that has answered must not answer twice")

			after, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-1"})
			require.NoError(t, err)
			assert.Equal(t, SessionStatusCompleted, after.Status, "the loser must not overwrite the winner")
			assert.Equal(t, "contract-response-1", after.VerifierResponseCode)
			assert.Empty(t, after.Error)
		})

		// A response code with a status that is NOT terminal still counts:
		// the code is minted as a presentation completes, so the browser has
		// already been handed something to fetch with.
		t.Run("a response code alone shuts the claim out", func(t *testing.T) {
			require.NoError(t, store.Save(ctx, &AuthorizationContext{
				SessionID:            "contract-outcome-2",
				State:                "contract-outcome-state-2",
				Status:               SessionStatusAwaitingPresentation,
				VerifierResponseCode: "contract-response-2",
			}))

			won, err := store.ClaimOutcome(ctx, &AuthorizationContext{
				SessionID: "contract-outcome-2",
				State:     "contract-outcome-state-2",
				Status:    SessionStatusError,
				Error:     "access_denied",
			})
			require.NoError(t, err)
			assert.False(t, won)

			after, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-2"})
			require.NoError(t, err)
			assert.Equal(t, "contract-response-2", after.VerifierResponseCode)
			assert.Empty(t, after.Error)
		})

		t.Run("a terminal status shuts the claim out", func(t *testing.T) {
			require.NoError(t, store.Save(ctx, &AuthorizationContext{
				SessionID: "contract-outcome-3",
				State:     "contract-outcome-state-3",
				Status:    SessionStatusError,
				Error:     "access_denied",
			}))

			won, err := store.ClaimOutcome(ctx, &AuthorizationContext{
				SessionID:            "contract-outcome-3",
				State:                "contract-outcome-state-3",
				Status:               SessionStatusCompleted,
				VerifierResponseCode: "contract-response-3",
			})
			require.NoError(t, err)
			assert.False(t, won, "a declined session must not be completed afterwards")

			after, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-3"})
			require.NoError(t, err)
			assert.Equal(t, SessionStatusError, after.Status)
			assert.Empty(t, after.VerifierResponseCode)
		})

		// A session nobody has heard of is a lost claim, not an error: the
		// caller needs to know it did not record an outcome, and that is all.
		t.Run("an unknown session loses without erroring", func(t *testing.T) {
			won, err := store.ClaimOutcome(ctx, &AuthorizationContext{
				SessionID: "contract-outcome-nobody",
				Status:    SessionStatusCompleted,
			})
			require.NoError(t, err)
			assert.False(t, won)
		})

		t.Run("exactly one of many concurrent claims wins", func(t *testing.T) {
			open(t, "contract-outcome-4", "contract-outcome-state-4")

			const claimants = 16
			var wins atomic.Int32
			var start sync.WaitGroup
			var done sync.WaitGroup
			start.Add(1)

			for i := range claimants {
				done.Add(1)
				go func(i int) {
					defer done.Done()
					outcome := &AuthorizationContext{
						SessionID: "contract-outcome-4",
						State:     "contract-outcome-state-4",
					}
					// Half claim the way a decline does and half the way a
					// completed presentation does; either must shut the
					// other out.
					if i%2 == 0 {
						outcome.Status = SessionStatusError
						outcome.Error = "access_denied"
					} else {
						outcome.Status = SessionStatusCompleted
						outcome.VerifierResponseCode = fmt.Sprintf("contract-response-4-%d", i)
					}
					start.Wait()
					won, err := store.ClaimOutcome(ctx, outcome)
					assert.NoError(t, err)
					if won {
						wins.Add(1)
					}
				}(i)
			}

			start.Done()
			done.Wait()
			assert.Equal(t, int32(1), wins.Load(), "exactly one claimant may record an outcome")

			// The winner's fields moved together, not a mixture of both.
			stored, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-4"})
			require.NoError(t, err)
			require.True(t, HasOutcome(stored))
			if stored.Status == SessionStatusError {
				assert.Equal(t, "access_denied", stored.Error)
				assert.Empty(t, stored.VerifierResponseCode, "a declined session has no response code to hand out")
			} else {
				assert.Equal(t, SessionStatusCompleted, stored.Status)
				assert.NotEmpty(t, stored.VerifierResponseCode)
				assert.Empty(t, stored.Error)
			}
		})

		// Read, preference write, claim - in that order, which is the
		// order the real flow produces.
		//
		// The verification handler reads the context, credential
		// verification runs, and the browser posts the preference on
		// its way to the wallet without awaiting it, so the write lands
		// in between. A claim that committed the caller's copy would
		// put wallet_follows_redirect back to the false it was read as,
		// and the completed same-device presentation would answer
		// without its redirect.
		t.Run("a preference written after the read survives the claim", func(t *testing.T) {
			open(t, "contract-outcome-pref", "contract-outcome-state-pref")

			// What the handler holds: the context as it was BEFORE the
			// preference was posted.
			inHand, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-pref"})
			require.NoError(t, err)
			require.False(t, inHand.WalletFollowsRedirect, "the premise: not set when the handler read it")

			follows := true
			require.NoError(t, store.SetDisplayPreferences(ctx, "contract-outcome-pref", true, &follows))

			claim := *inHand
			claim.Status = SessionStatusCompleted
			claim.VerifierResponseCode = "contract-response-pref"
			won, err := store.ClaimOutcome(ctx, &claim)
			require.NoError(t, err)
			require.True(t, won)

			assert.True(t, claim.WalletFollowsRedirect,
				"the winner is told what was committed, because that is what decides the redirect")
			assert.True(t, claim.ShowCredentialDetails)

			stored, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-pref"})
			require.NoError(t, err)
			assert.True(t, stored.WalletFollowsRedirect, "and the stored preference is the one that was posted")
			assert.True(t, stored.ShowCredentialDetails)
			assert.Equal(t, SessionStatusCompleted, stored.Status, "while the outcome is still the claimed one")
			assert.Equal(t, "contract-response-pref", stored.VerifierResponseCode)
		})

		// And the other direction, which omitempty makes a separate
		// case: a preference turned OFF is absent from a document
		// store, so a claim that only merged fields it could see would
		// write the caller's true straight back over it.
		t.Run("a preference turned off after the read survives the claim", func(t *testing.T) {
			require.NoError(t, store.Save(ctx, &AuthorizationContext{
				SessionID:             "contract-outcome-pref-off",
				State:                 "contract-outcome-state-pref-off",
				Status:                SessionStatusAwaitingPresentation,
				ShowCredentialDetails: true,
			}))

			inHand, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-pref-off"})
			require.NoError(t, err)
			require.True(t, inHand.ShowCredentialDetails, "the premise: on when the handler read it")

			require.NoError(t, store.SetDisplayPreferences(ctx, "contract-outcome-pref-off", false, nil))

			claim := *inHand
			claim.Status = SessionStatusCompleted
			claim.VerifierResponseCode = "contract-response-pref-off"
			won, err := store.ClaimOutcome(ctx, &claim)
			require.NoError(t, err)
			require.True(t, won)
			assert.False(t, claim.ShowCredentialDetails)

			stored, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-outcome-pref-off"})
			require.NoError(t, err)
			assert.False(t, stored.ShowCredentialDetails, "the preference that was turned off stays off")
		})
	})

	// A resume REPLACES the prepared query, and the replacement is what
	// comes back - from the call and from a later read.
	//
	// The query is stored twice (dcql_query and dcql_query_exact, which
	// is preferred on read), so a backend that moves only one of them
	// answers with the query the resume replaced while reporting
	// success. Asserted as JSON text because the exact copy is text: a
	// comparison that goes through float64 is the one thing that cannot
	// see a rounded req param.
	t.Run("ResumeIssuerStateReplacesTheQuery", func(t *testing.T) {
		prepared := dcqlWithParam("prepared", "1.00000000000000001")
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:   "contract-resume-q",
			IssuerState: "contract-issuer-state-q",
			DCQLQuery:   prepared,
		}))

		resume := dcqlWithParam("resumed", "123456789012345678901234567890")
		resumed, err := store.ResumeIssuerState(ctx, "contract-issuer-state-q", &IssuerStateResume{
			AuthSession: "contract-auth-session-q",
			DCQLQuery:   resume,
			ExpiresAt:   time.Now().Add(time.Hour).Unix(),
			CreatedAt:   time.Now(),
		})
		require.NoError(t, err)
		require.NotNil(t, resumed.DCQLQuery)
		assertQueryIs(t, resume, resumed.DCQLQuery, "the resumed query is what the call returns")

		stored, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-resume-q"})
		require.NoError(t, err)
		require.NotNil(t, stored.DCQLQuery)
		assertQueryIs(t, resume, stored.DCQLQuery, "and what the next read finds")
	})

	// And a resume carrying NO query leaves none behind. Same defect,
	// the other way round: an exact copy that outlives the query it was
	// derived from is read back in preference to the absence, so the
	// session resolves to a query nobody resumed it with.
	t.Run("ResumeIssuerStateWithoutAQueryClearsIt", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:   "contract-resume-n",
			IssuerState: "contract-issuer-state-n",
			DCQLQuery:   dcqlWithParam("prepared", "7"),
		}))

		resumed, err := store.ResumeIssuerState(ctx, "contract-issuer-state-n", &IssuerStateResume{
			AuthSession: "contract-auth-session-n",
			ExpiresAt:   time.Now().Add(time.Hour).Unix(),
			CreatedAt:   time.Now(),
		})
		require.NoError(t, err)
		assert.Nil(t, resumed.DCQLQuery, "a resume with no query resumes to no query")

		stored, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-resume-n"})
		require.NoError(t, err)
		assert.Nil(t, stored.DCQLQuery, "and the next read must not find the prepared one")
	})

	// And a resume whose query holds a number no backend can store in
	// its structured form still resumes, with the number intact.
	//
	// 1e400 is past int64 and float64 both, so the document-valued copy
	// cannot hold it at all - which is what the exact text copy is for.
	// A backend that lets that copy's encoder decide the fate of the
	// whole update refuses the resume outright, and a prepared session
	// becomes unresumable because of a req param the operator was
	// entitled to configure.
	t.Run("ResumeIssuerStateWithAnUnstorableNumber", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:   "contract-resume-x",
			IssuerState: "contract-issuer-state-x",
			DCQLQuery:   dcqlWithParam("prepared", "7"),
		}))

		resume := dcqlWithParam("resumed", "1e400")
		resumed, err := store.ResumeIssuerState(ctx, "contract-issuer-state-x", &IssuerStateResume{
			AuthSession: "contract-auth-session-x",
			DCQLQuery:   resume,
			ExpiresAt:   time.Now().Add(time.Hour).Unix(),
			CreatedAt:   time.Now(),
		})
		require.NoError(t, err, "a req param beyond float64 must not make the resume fail")
		require.NotNil(t, resumed.DCQLQuery)
		assertQueryIs(t, resume, resumed.DCQLQuery, "the resumed query is what the call returns")

		stored, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "contract-resume-x"})
		require.NoError(t, err)
		require.NotNil(t, stored.DCQLQuery)
		assertQueryIs(t, resume, stored.DCQLQuery, "and what the next read finds")
	})

	t.Run("GetByQueryFields", func(t *testing.T) {
		result, err := store.Get(ctx, &AuthorizationContext{State: "state-1"})
		require.NoError(t, err)
		assert.Equal(t, "contract-session-1", result.SessionID)
	})

	t.Run("Update", func(t *testing.T) {
		doc := &AuthorizationContext{
			SessionID:  "contract-session-1",
			RequestURI: "https://example.com/req1",
			Code:       "code-1-updated",
			State:      "state-1",
		}
		require.NoError(t, store.Update(ctx, doc))

		result, err := store.GetByID(ctx, "contract-session-1")
		require.NoError(t, err)
		assert.Equal(t, "code-1-updated", result.Code)
	})

	t.Run("Consent", func(t *testing.T) {
		require.NoError(t, store.Consent(ctx, &AuthorizationContext{RequestURI: "https://example.com/req1"}))

		result, err := store.GetByID(ctx, "contract-session-1")
		require.NoError(t, err)
		assert.True(t, result.Consent)
	})

	t.Run("AddToken", func(t *testing.T) {
		token := &Token{AccessToken: "contract-access-token", ExpiresAt: time.Now().Add(time.Hour).Unix()}
		require.NoError(t, store.AddToken(ctx, "code-1-updated", token))

		result, err := store.GetByAccessToken(ctx, "contract-access-token")
		require.NoError(t, err)
		assert.Equal(t, "contract-session-1", result.SessionID)
	})

	t.Run("GetWithAccessToken", func(t *testing.T) {
		result, err := store.GetWithAccessToken(ctx, "contract-access-token")
		require.NoError(t, err)
		assert.Equal(t, "contract-session-1", result.SessionID)
	})

	t.Run("SetAuthenticSource", func(t *testing.T) {
		require.NoError(t, store.SetAuthenticSource(ctx, &AuthorizationContext{SessionID: "contract-session-1"}, "test-source"))

		result, err := store.GetByID(ctx, "contract-session-1")
		require.NoError(t, err)
		assert.Equal(t, "test-source", result.AuthenticSource)
	})

	t.Run("ForfeitAuthorizationCode", func(t *testing.T) {
		doc := &AuthorizationContext{
			SessionID: "contract-forfeit-session",
			Code:      "forfeit-code",
		}
		require.NoError(t, store.Save(ctx, doc))

		result, err := store.ForfeitAuthorizationCode(ctx, &AuthorizationContext{Code: "forfeit-code"})
		require.NoError(t, err)
		assert.True(t, result.Forfeited)

		// Second forfeit should fail
		_, err = store.ForfeitAuthorizationCode(ctx, &AuthorizationContext{Code: "forfeit-code"})
		assert.Error(t, err)
	})

	t.Run("MarkCodeAsForfeited", func(t *testing.T) {
		doc := &AuthorizationContext{
			SessionID: "contract-mark-session",
			Code:      "mark-code",
		}
		require.NoError(t, store.Save(ctx, doc))

		require.NoError(t, store.MarkCodeAsForfeited(ctx, "contract-mark-session"))

		result, err := store.GetByID(ctx, "contract-mark-session")
		require.NoError(t, err)
		assert.True(t, result.Forfeited)
	})

	t.Run("RedeemPreAuthorizedCode", func(t *testing.T) {
		doc := &AuthorizationContext{
			SessionID: "contract-preauth-session",
			Code:      "contract-preauth-code",
			Scopes:    []string{"openid"},
		}
		require.NoError(t, store.Save(ctx, doc))

		// First client redeems
		result, err := store.RedeemPreAuthorizedCode(ctx, "contract-preauth-code", "tp-1")
		require.NoError(t, err)
		assert.Contains(t, result.RedeemedBy, "tp-1")

		// Second client redeems
		result, err = store.RedeemPreAuthorizedCode(ctx, "contract-preauth-code", "tp-2")
		require.NoError(t, err)
		assert.Contains(t, result.RedeemedBy, "tp-1")
		assert.Contains(t, result.RedeemedBy, "tp-2")

		// Same client rejected
		_, err = store.RedeemPreAuthorizedCode(ctx, "contract-preauth-code", "tp-1")
		assert.Error(t, err)
	})

	t.Run("ConsumeTXCodeAttempt", func(t *testing.T) {
		doc := &AuthorizationContext{
			SessionID: "contract-txcode-session",
			Code:      "contract-txcode-code",
			TXCode:    "123456",
		}
		require.NoError(t, store.Save(ctx, doc))

		for i := range MaxTXCodeAttempts {
			result, err := store.ConsumeTXCodeAttempt(ctx, "contract-txcode-code")
			require.NoError(t, err)
			assert.Equal(t, i+1, result.TXCodeAttempts)
			assert.False(t, result.Forfeited)
		}

		// One over the cap: forfeits and reports lockout
		_, err := store.ConsumeTXCodeAttempt(ctx, "contract-txcode-code")
		assert.ErrorIs(t, err, ErrTXCodeAttemptsExceeded)

		locked, err := store.GetByAuthorizationCode(ctx, "contract-txcode-code")
		require.NoError(t, err)
		assert.True(t, locked.Forfeited)

		// After forfeiture, further calls surface the forfeited state, not lockout.
		_, err = store.ConsumeTXCodeAttempt(ctx, "contract-txcode-code")
		assert.Error(t, err)
		assert.NotErrorIs(t, err, ErrTXCodeAttemptsExceeded)

		// Unknown code
		_, err = store.ConsumeTXCodeAttempt(ctx, "contract-txcode-missing")
		assert.ErrorIs(t, err, ErrNoDocuments)
	})

	t.Run("Delete", func(t *testing.T) {
		require.NoError(t, store.Delete(ctx, "contract-session-1"))

		_, err := store.GetByID(ctx, "contract-session-1")
		assert.ErrorIs(t, err, ErrNoDocuments)
	})

	t.Run("Create_Alias", func(t *testing.T) {
		doc := &AuthorizationContext{
			SessionID: "contract-create-alias",
			Code:      "create-alias-code",
		}
		require.NoError(t, store.Create(ctx, doc))

		result, err := store.GetByID(ctx, "contract-create-alias")
		require.NoError(t, err)
		assert.Equal(t, "contract-create-alias", result.SessionID)
	})

	t.Run("SaveNilDoc", func(t *testing.T) {
		assert.Error(t, store.Save(ctx, nil))
	})

	t.Run("SaveEmptySessionID", func(t *testing.T) {
		assert.Error(t, store.Save(ctx, &AuthorizationContext{}))
	})

	t.Run("GetNilQuery", func(t *testing.T) {
		_, err := store.Get(ctx, nil)
		assert.Error(t, err)
	})

	t.Run("GetByID_NotFound", func(t *testing.T) {
		_, err := store.GetByID(ctx, "nonexistent")
		assert.ErrorIs(t, err, ErrNoDocuments)
	})

	t.Run("GetByAccessToken_Empty", func(t *testing.T) {
		_, err := store.GetByAccessToken(ctx, "")
		assert.Error(t, err)
	})

	// The one-shot guarantee the Authorization Challenge Endpoint runs on,
	// asserted against every backend rather than only the one the handler
	// tests happen to use.
	//
	// It is implemented differently in each - a locked read-modify-write in
	// memory, a single FindOneAndUpdate in MongoDB - and MongoDB is the
	// deployment where it matters, because that is where two APIGW
	// instances can be answering the same wallet's retry at once. A
	// contract that is only exercised in memory says nothing about the
	// implementation that carries the risk.
	t.Run("ClaimAuthSession", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:                 "contract-claim-1",
			Code:                      "contract-claim-code-1",
			AuthSession:               "contract-handle-1",
			AuthSessionDPoPThumbprint: "contract-thumbprint-1",
		}))

		claimed, err := store.ClaimAuthSession(ctx, "contract-handle-1")
		require.NoError(t, err)
		require.NotNil(t, claimed)

		// The claimant is handed the exchange as it was, because the DPoP
		// binding is what the authorization code inherits...
		assert.Equal(t, "contract-thumbprint-1", claimed.AuthSessionDPoPThumbprint)
		// ...but not the handle. Anything downstream that persists this
		// document would otherwise write it straight back.
		assert.Empty(t, claimed.AuthSession)

		// Exactly one claimant: the second request finds nothing, whether
		// it is a retry or the other half of a race.
		second, err := store.ClaimAuthSession(ctx, "contract-handle-1")
		assert.ErrorIs(t, err, ErrNoDocuments)
		assert.Nil(t, second)

		// And the handle stops resolving, while the context it named
		// stays reachable by the code it produced.
		_, err = store.Get(ctx, &AuthorizationContext{AuthSession: "contract-handle-1"})
		assert.ErrorIs(t, err, ErrNoDocuments)

		stored, err := store.GetByID(ctx, "contract-claim-1")
		require.NoError(t, err)
		assert.Empty(t, stored.AuthSession)
		assert.Equal(t, "contract-thumbprint-1", stored.AuthSessionDPoPThumbprint)
	})

	// Sequentially, the second claim arrives after the first has finished.
	// The case the implementation actually has to survive is the one where
	// it does not - two APIGW instances answering the same wallet's retry
	// at the same moment - and that is a property of the STORE, which is
	// why it is asserted here against each of them.
	t.Run("ClaimAuthSession_Concurrent", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:                 "contract-claim-race",
			Code:                      "contract-claim-race-code",
			AuthSession:               "contract-handle-race",
			AuthSessionDPoPThumbprint: "contract-thumbprint-race",
		}))

		const contenders = 8
		var (
			start     sync.WaitGroup
			finished  sync.WaitGroup
			succeeded atomic.Int32
		)
		start.Add(1)
		finished.Add(contenders)

		for range contenders {
			go func() {
				defer finished.Done()
				start.Wait()
				claimed, err := store.ClaimAuthSession(ctx, "contract-handle-race")
				if err == nil && claimed != nil {
					succeeded.Add(1)
				}
			}()
		}
		start.Done()
		finished.Wait()

		assert.Equal(t, int32(1), succeeded.Load(),
			"exactly one of %d concurrent claimants may take the handle", contenders)
	})

	t.Run("ClaimAuthSession_Unknown", func(t *testing.T) {
		claimed, err := store.ClaimAuthSession(ctx, "contract-handle-never-issued")
		assert.ErrorIs(t, err, ErrNoDocuments)
		assert.Nil(t, claimed)
	})

	// ExtendExpiry never shortens, and nothing else may shorten behind it.
	//
	// The guarantee is implemented with $max in MongoDB, which protects
	// concurrent ExtendExpiry calls against each other - and protects
	// nothing at all from a whole-document write that carries an older
	// expires_at. /authorize does exactly that a moment later when it
	// records the auth provider, so the two have to be tested together or
	// the guarantee is only true in isolation.
	t.Run("SetAuthProviderPreservesExtendedExpiry", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:  "contract-provider-1",
			RequestURI: "https://example.com/req-provider-1",
			Code:       "contract-provider-code-1",
			ExpiresAt:  time.Now().Add(time.Minute).Unix(),
		}))

		// The deadline as a slower concurrent request would have read it,
		// before the extension. Copied out by value: the memory store
		// hands back the pointer it holds, so the document itself would
		// follow the extension and prove nothing.
		before, err := store.GetByID(ctx, "contract-provider-1")
		require.NoError(t, err)
		staleExpiresAt := before.ExpiresAt

		extended := time.Now().Add(10 * time.Minute).Unix()
		require.NoError(t, store.ExtendExpiry(ctx,
			&AuthorizationContext{RequestURI: "https://example.com/req-provider-1"}, extended))

		require.NoError(t, store.SetAuthProvider(ctx, "contract-provider-1", AuthProviderFields{
			AuthProvider:    "openid4vp",
			DataSource:      "datastore",
			RemoteName:      "remote",
			AuthenticSource: "source",
		}))

		result, err := store.GetByID(ctx, "contract-provider-1")
		require.NoError(t, err)
		assert.Equal(t, "openid4vp", result.AuthProvider)
		assert.Equal(t, "datastore", result.DataSource)
		assert.Equal(t, "remote", result.RemoteName)
		assert.Equal(t, "source", result.AuthenticSource)
		assert.Equal(t, extended, result.ExpiresAt,
			"recording the auth provider must not write back an older deadline")
		assert.Less(t, staleExpiresAt, result.ExpiresAt,
			"the test is only meaningful if the extension actually moved the deadline")
	})

	// ExtendExpiry has to answer to a session_id as well as a request_uri:
	// an Interactive Authorization exchange has just had its auth_session
	// claimed when its code's life begins, so there is no handle left to
	// name it by.
	t.Run("ExtendExpiryBySessionID", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID: "contract-extend-1",
			Code:      "contract-extend-code-1",
			ExpiresAt: time.Now().Add(time.Minute).Unix(),
		}))

		extended := time.Now().Add(10 * time.Minute).Unix()
		require.NoError(t, store.ExtendExpiry(ctx,
			&AuthorizationContext{SessionID: "contract-extend-1"}, extended))

		result, err := store.GetByID(ctx, "contract-extend-1")
		require.NoError(t, err)
		assert.Equal(t, extended, result.ExpiresAt)

		// And still never shortens.
		require.NoError(t, store.ExtendExpiry(ctx,
			&AuthorizationContext{SessionID: "contract-extend-1"}, time.Now().Add(time.Second).Unix()))
		result, err = store.GetByID(ctx, "contract-extend-1")
		require.NoError(t, err)
		assert.Equal(t, extended, result.ExpiresAt, "ExtendExpiry must never shorten")
	})

	// The issuer-initiated handle has to be replaced BY the opened
	// exchange, in one mutation.
	//
	// Claiming and then persisting as two writes has a failure mode with
	// no recovery: the claim lands, the persist does not, and the document
	// has lost its issuer_state without ever gaining an auth_session - so
	// the prepared issuance is unreachable by either handle and nothing,
	// including the issuer that prepared it, can get it back. There is no
	// state in which that is true here, because there is only one write.
	t.Run("ClaimIssuerState", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:   "contract-issuer-1",
			Code:        "contract-issuer-code-1",
			IssuerState: "contract-issuer-handle-1",
		}))

		opened, err := store.GetByID(ctx, "contract-issuer-1")
		require.NoError(t, err)
		toStore := *opened
		toStore.AuthSession = "contract-issuer-auth-session-1"
		toStore.AuthSessionDPoPThumbprint = "contract-issuer-thumbprint-1"
		toStore.WalletClientID = "wallet-1"

		claimed, err := store.ClaimIssuerState(ctx, "contract-issuer-handle-1", &toStore)
		require.NoError(t, err)
		require.NotNil(t, claimed)
		assert.Empty(t, claimed.IssuerState)
		assert.Equal(t, "contract-issuer-auth-session-1", claimed.AuthSession)
		assert.Equal(t, "wallet-1", claimed.WalletClientID)

		// The handle is spent and the exchange is open, both at once:
		// there is no observable moment with neither.
		_, err = store.Get(ctx, &AuthorizationContext{IssuerState: "contract-issuer-handle-1"})
		assert.ErrorIs(t, err, ErrNoDocuments)

		byHandle, err := store.Get(ctx, &AuthorizationContext{AuthSession: "contract-issuer-auth-session-1"})
		require.NoError(t, err, "the exchange the claim opened must be resolvable by its auth_session")
		assert.Equal(t, "contract-issuer-1", byHandle.SessionID)

		// Exactly one claimant: an issuance prepared for one Holder opens
		// one exchange, not one per wallet that scans the offer.
		second, err := store.ClaimIssuerState(ctx, "contract-issuer-handle-1", &toStore)
		assert.ErrorIs(t, err, ErrNoDocuments)
		assert.Nil(t, second)
	})

	t.Run("ClaimIssuerState_Concurrent", func(t *testing.T) {
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID:   "contract-issuer-race",
			Code:        "contract-issuer-race-code",
			IssuerState: "contract-issuer-handle-race",
		}))

		base, err := store.GetByID(ctx, "contract-issuer-race")
		require.NoError(t, err)

		const contenders = 8
		var (
			start     sync.WaitGroup
			finished  sync.WaitGroup
			succeeded atomic.Int32
		)
		start.Add(1)
		finished.Add(contenders)

		for i := range contenders {
			go func() {
				defer finished.Done()
				opened := *base
				opened.AuthSession = fmt.Sprintf("contract-issuer-race-session-%d", i)
				start.Wait()
				claimed, err := store.ClaimIssuerState(ctx, "contract-issuer-handle-race", &opened)
				if err == nil && claimed != nil {
					succeeded.Add(1)
				}
			}()
		}
		start.Done()
		finished.Wait()

		assert.Equal(t, int32(1), succeeded.Load(),
			"exactly one of %d concurrent claimants may open the prepared issuance", contenders)
	})

	t.Run("ClaimIssuerState_Unknown", func(t *testing.T) {
		claimed, err := store.ClaimIssuerState(ctx, "contract-issuer-never-prepared",
			&AuthorizationContext{SessionID: "contract-issuer-1"})
		assert.ErrorIs(t, err, ErrNoDocuments)
		assert.Nil(t, claimed)
	})

	t.Run("ClaimIssuerState_Empty", func(t *testing.T) {
		_, err := store.ClaimIssuerState(ctx, "", &AuthorizationContext{SessionID: "contract-issuer-1"})
		assert.Error(t, err)

		_, err = store.ClaimIssuerState(ctx, "contract-issuer-handle-1", nil)
		assert.Error(t, err)
	})

	t.Run("ClaimAuthSession_Empty", func(t *testing.T) {
		_, err := store.ClaimAuthSession(ctx, "")
		assert.Error(t, err)
	})
}

// Get returns the cached pointer and then releases the lock, so a caller
// that fetched a context is still reading the struct the store holds.
// Claiming the handle used to WRITE into that struct, which `go test
// -race` reports as a data race against any such reader - and a race on a
// field that decides whether an exchange is still claimable is not a
// theoretical one.
//
// The claim now replaces the stored document instead. The reader keeps a
// consistent pre-claim snapshot; the post-claim state is reachable through
// the cache, which is where it belongs.
//
// This test only means anything under -race, which is how CI runs it.
func TestClaimAuthSessionDoesNotWriteIntoAHandedOutContext(t *testing.T) {
	store := NewMemoryStore(5 * time.Minute)
	ctx := t.Context()

	require.NoError(t, store.Save(ctx, &AuthorizationContext{
		SessionID:   "claim-reader-race",
		AuthSession: "claim-reader-handle",
		Code:        "claim-reader-code",
	}))

	// A caller that fetched the context before the claim, as every
	// handler does.
	held, err := store.Get(ctx, &AuthorizationContext{SessionID: "claim-reader-race"})
	require.NoError(t, err)
	require.Equal(t, "claim-reader-handle", held.AuthSession)

	// The read is ASSERTED, not discarded. `_ = held.AuthSession` is a
	// read the compiler may remove, and a removed read races with
	// nothing: the test would pass even if the claim mutated the context
	// the store had handed out, which is the whole thing it exists to
	// catch. Collecting the values and checking them afterwards makes the
	// read observable, and also pins the snapshot - a caller holding this
	// pointer must keep seeing the handle it fetched.
	var wg sync.WaitGroup
	seen := make([]string, 0, 2000)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 2000 {
			seen = append(seen, held.AuthSession)
		}
	}()
	go func() {
		defer wg.Done()
		claimed, err := store.ClaimAuthSession(ctx, "claim-reader-handle")
		assert.NoError(t, err)
		if claimed != nil {
			assert.Empty(t, claimed.AuthSession, "the returned copy must not carry the handle")
		}
	}()
	wg.Wait()

	require.Len(t, seen, 2000, "the reads must actually have happened")
	for _, got := range seen {
		require.Equal(t, "claim-reader-handle", got,
			"a caller holding the context it fetched must keep seeing the handle it fetched")
	}

	// And the claim did take effect in the store, so the absence of a
	// race is not the absence of the write.
	reclaimed, err := store.ClaimAuthSession(ctx, "claim-reader-handle")
	require.ErrorIs(t, err, ErrNoDocuments, "the handle must stop resolving once claimed")
	require.Nil(t, reclaimed)

	stored, err := store.Get(ctx, &AuthorizationContext{SessionID: "claim-reader-race"})
	require.NoError(t, err)
	assert.Empty(t, stored.AuthSession, "the stored document must have had its handle cleared")
	assert.Equal(t, "claim-reader-code", stored.Code, "and nothing else")
}

// A resume replaces the whole document and rotates indexed fields, so the
// OLD document's indices have to go - exactly as Update does it.
//
// EphemeralEncryptionKeyID is the one that matters: it is minted afresh on
// resume so the key's life matches the exchange's. Deleting only the
// issuer_state index left the prepared kid resolving the live exchange
// after the rotation that exists to retire it, and nothing ever cleaned it
// up - eviction removes the indices of the document it evicts, which names
// only the current kid.
func TestClaimIssuerStateRemovesTheOldDocumentsIndices(t *testing.T) {
	store := NewMemoryStore(5 * time.Minute)
	ctx := t.Context()

	prepared := &AuthorizationContext{
		SessionID:                "resume-indices",
		IssuerState:              "resume-istate",
		EphemeralEncryptionKeyID: "kid-prepared",
		Code:                     "resume-code",
	}
	require.NoError(t, store.Save(ctx, prepared))

	// The fixture's precondition: the prepared kid really does resolve
	// before the resume, or the assertion below would pass on a context
	// that was never reachable.
	found, err := store.Get(ctx, &AuthorizationContext{EphemeralEncryptionKeyID: "kid-prepared"})
	require.NoError(t, err)
	require.Equal(t, "resume-indices", found.SessionID)

	opened := *prepared
	opened.EphemeralEncryptionKeyID = "kid-resumed"
	opened.AuthSession = "resume-handle"

	claimed, err := store.ClaimIssuerState(ctx, "resume-istate", &opened)
	require.NoError(t, err)
	require.Empty(t, claimed.IssuerState)

	stale, err := store.Get(ctx, &AuthorizationContext{EphemeralEncryptionKeyID: "kid-prepared"})
	require.ErrorIs(t, err, ErrNoDocuments,
		"the prepared key id must stop resolving once the resume has rotated it")
	require.Nil(t, stale)

	// And the current one does resolve, so the cleanup did not take the
	// live index with it.
	current, err := store.Get(ctx, &AuthorizationContext{EphemeralEncryptionKeyID: "kid-resumed"})
	require.NoError(t, err)
	assert.Equal(t, "resume-indices", current.SessionID)
	assert.Equal(t, "resume-handle", current.AuthSession)

	// The other indices the opened document still carries survive too.
	byCode, err := store.Get(ctx, &AuthorizationContext{Code: "resume-code"})
	require.NoError(t, err)
	assert.Equal(t, "resume-indices", byCode.SessionID)
}

// ExtendExpiry promises the same query fields as Get, and three were
// missing from the in-memory resolver: VerifierResponseCode,
// EphemeralEncryptionKeyID and RequestObjectID. A query Get and Mongo's
// ExtendExpiry both answered failed in memory with "no searchable field
// set" - a backend difference that only shows up for some callers, which
// is worse than either behaviour on its own.
//
// Get and ExtendExpiry now share one resolver, so the list of fields a
// context can be found by lives in one place and cannot drift again. This
// test asserts the contract through BOTH, for every field.
func TestExtendExpiryResolvesEveryFieldGetDoes(t *testing.T) {
	store := NewMemoryStore(5 * time.Minute)
	ctx := t.Context()

	base := int64(1000)
	require.NoError(t, store.Save(ctx, &AuthorizationContext{
		SessionID:                "every-field",
		RequestURI:               "urn:req:1",
		Code:                     "code-1",
		State:                    "state-1",
		VerifierResponseCode:     "vrc-1",
		EphemeralEncryptionKeyID: "kid-1",
		RequestObjectID:          "roid-1",
		AuthSession:              "handle-1",
		IssuerState:              "istate-1",
		ExpiresAt:                base,
	}))

	for name, query := range map[string]*AuthorizationContext{
		"session_id":             {SessionID: "every-field"},
		"request_uri":            {RequestURI: "urn:req:1"},
		"code":                   {Code: "code-1"},
		"state":                  {State: "state-1"},
		"verifier_response_code": {VerifierResponseCode: "vrc-1"},
		"ephemeral_key_id":       {EphemeralEncryptionKeyID: "kid-1"},
		"request_object_id":      {RequestObjectID: "roid-1"},
		"auth_session":           {AuthSession: "handle-1"},
		"issuer_state":           {IssuerState: "istate-1"},
	} {
		t.Run(name, func(t *testing.T) {
			// Get answers it - the half that was always true.
			found, err := store.Get(ctx, query)
			require.NoError(t, err, "Get must resolve by %s", name)
			require.Equal(t, "every-field", found.SessionID)

			// And so must ExtendExpiry, which is the half that did not.
			base++
			require.NoError(t, store.ExtendExpiry(ctx, query, base),
				"ExtendExpiry must resolve by %s, like Get and like the Mongo backend", name)

			after, err := store.Get(ctx, &AuthorizationContext{SessionID: "every-field"})
			require.NoError(t, err)
			assert.Equal(t, base, after.ExpiresAt, "the extension must have been applied")
		})
	}
}

// A malformed replacement must be refused before the claim, as MongoStore
// does, so the issuer_state stays claimable on both backends.
func TestClaimIssuerStateValidatesBeforeClaiming(t *testing.T) {
	store := NewMemoryStore(5 * time.Minute)
	ctx := t.Context()

	prepared := &AuthorizationContext{SessionID: "resume-invalid", IssuerState: "invalid-istate"}
	require.NoError(t, store.Save(ctx, prepared))

	opened := *prepared
	opened.AuthSession = "invalid-handle"
	opened.CodeChallenge = strings.Repeat("c", 129)

	claimed, err := store.ClaimIssuerState(ctx, "invalid-istate", &opened)
	require.Error(t, err)
	require.Nil(t, claimed)

	still, err := store.Get(ctx, &AuthorizationContext{IssuerState: "invalid-istate"})
	require.NoError(t, err, "a refused replacement must not consume the issuer_state")
	assert.Empty(t, still.AuthSession)
}

// Get hands a caller the stored document, which is what keeps a
// read-modify-Update caller from erasing an in-store mutation that landed
// in between: the forfeited code it writes back is the same struct the
// forfeit was recorded on.
//
// That is the property this PR relied on when it narrowed its snapshot to
// GetSnapshot instead of changing Get, so it is pinned here rather than
// left as an observation.
//
// NOT a shared contract test, because MongoStore does not have this
// property and never did: every Mongo read decodes a fresh struct and
// Update replaces the document, so the same interleaving loses the
// forfeit there. That divergence is real and predates this change - it is
// the wider lost-update hazard in Update, which wants version-checked
// writes to fix properly - and asserting it as a contract both backends
// meet would be asserting something false.
func TestMemoryStore_GetKeepsAConcurrentForfeitVisible(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(5 * time.Minute)

	require.NoError(t, store.Save(ctx, &AuthorizationContext{
		SessionID: "forfeit-1",
		Code:      "forfeit-code",
	}))

	// What a read-modify-Update caller does: read, change a field of its
	// own, write back.
	held, err := store.Get(ctx, &AuthorizationContext{SessionID: "forfeit-1"})
	require.NoError(t, err)
	held.AuthProvider = "some-provider"

	// Meanwhile the code is redeemed and consumed.
	_, err = store.ForfeitAuthorizationCode(ctx, &AuthorizationContext{Code: "forfeit-code"})
	require.NoError(t, err)

	require.NoError(t, store.Update(ctx, held))

	after, err := store.GetSnapshot(ctx, &AuthorizationContext{SessionID: "forfeit-1"})
	require.NoError(t, err)
	assert.True(t, after.Forfeited,
		"a consumed code must not be resurrected by a caller that read before it was consumed")
	assert.Equal(t, "some-provider", after.AuthProvider, "and the caller's own change must still land")
}

func TestMemoryStore_RetentionFollowsCreatedAt(t *testing.T) {
	const ttl = 5 * time.Second
	runAuthContextStoreRetentionTests(t, NewMemoryStore(ttl), ttl)
}

// The same rule for the two writes this store grew for the outcome race.
//
// Both replace the stored document, so both can re-anchor the entry on
// "now" rather than on CreatedAt - and a preference POST is a write the
// browser can repeat, so a session that never completes would be held open
// for as long as the page is. Asserted on the entry's expiry rather than by
// waiting for it: the deadline is the thing under test, and reading it is
// exact where a timed poll is a race against the margin it is given.
func TestMemoryStoreOutcomeWritesKeepTheCreatedAtExpiry(t *testing.T) {
	ctx := context.Background()
	const ttl = time.Hour
	store := NewMemoryStore(ttl)

	createdAt := time.Now().Add(-30 * time.Minute)
	require.NoError(t, store.Save(ctx, &AuthorizationContext{
		SessionID: "retention-outcome",
		CreatedAt: createdAt,
	}))

	want := createdAt.Add(ttl)
	expiry := func(t *testing.T) time.Time {
		t.Helper()
		item := store.cache.Get("retention-outcome")
		require.NotNil(t, item)
		return item.ExpiresAt()
	}
	require.WithinDuration(t, want, expiry(t), time.Second, "the premise: Save anchors on CreatedAt")

	follows := true
	require.NoError(t, store.SetDisplayPreferences(ctx, "retention-outcome", true, &follows))
	assert.WithinDuration(t, want, expiry(t), time.Second,
		"a display preference restarted the countdown")

	held, err := store.GetByID(ctx, "retention-outcome")
	require.NoError(t, err)
	claim := *held
	claim.Status = SessionStatusCompleted
	claim.VerifierResponseCode = "retention-outcome-code"
	won, err := store.ClaimOutcome(ctx, &claim)
	require.NoError(t, err)
	require.True(t, won)
	assert.WithinDuration(t, want, expiry(t), time.Second,
		"recording an outcome restarted the countdown")
}

// Exactly one outcome is recorded, however many arrive at once.
//
// This is the race the verifier had: a wallet's error response and the
// presentation it was racing each read the session, each found it still open,
// and each saved its own copy. The last write won and the first outcome was
// erased - after it had already been reported to the browser.
func TestClaimOutcomeAdmitsExactlyOneWinner(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(5 * time.Minute)

	const sessionID = "racing-session"
	require.NoError(t, store.Save(ctx, &AuthorizationContext{
		SessionID: sessionID,
		State:     "racing-state",
		Status:    SessionStatusAwaitingPresentation,
	}))

	const claimants = 32
	var wins atomic.Int32
	var start sync.WaitGroup
	var done sync.WaitGroup
	start.Add(1)

	for i := range claimants {
		done.Add(1)
		go func(i int) {
			defer done.Done()
			outcome := &AuthorizationContext{
				SessionID: sessionID,
				State:     "racing-state",
			}
			// Half claim the way a decline does, half the way a completed
			// presentation does - both are outcomes, and either must shut
			// the other out.
			if i%2 == 0 {
				outcome.Status = SessionStatusError
				outcome.Error = "access_denied"
			} else {
				outcome.Status = SessionStatusCompleted
				outcome.VerifierResponseCode = fmt.Sprintf("response-%d", i)
			}

			start.Wait()
			won, err := store.ClaimOutcome(ctx, outcome)
			assert.NoError(t, err)
			if won {
				wins.Add(1)
			}
		}(i)
	}

	start.Done()
	done.Wait()

	assert.Equal(t, int32(1), wins.Load(), "exactly one claimant may record an outcome")

	// And the stored session carries the winner's outcome, not a mixture of
	// both: the fields move together or not at all.
	stored, err := store.GetByID(ctx, sessionID)
	require.NoError(t, err)
	require.True(t, HasOutcome(stored), "the session must end up answered")
	if stored.Status == SessionStatusError {
		assert.Equal(t, "access_denied", stored.Error)
		assert.Empty(t, stored.VerifierResponseCode, "a declined session has no response code to hand out")
	} else {
		assert.Equal(t, SessionStatusCompleted, stored.Status)
		assert.NotEmpty(t, stored.VerifierResponseCode)
		assert.Empty(t, stored.Error)
	}

	// A late claimant is told it lost rather than erroring, and changes
	// nothing.
	before := *stored
	won, err := store.ClaimOutcome(ctx, &AuthorizationContext{
		SessionID: sessionID,
		State:     "racing-state",
		Status:    SessionStatusError,
		Error:     "too_late",
	})
	require.NoError(t, err)
	assert.False(t, won)

	after, err := store.GetByID(ctx, sessionID)
	require.NoError(t, err)
	assert.Equal(t, before.Status, after.Status)
	assert.Equal(t, before.Error, after.Error)
	assert.Equal(t, before.VerifierResponseCode, after.VerifierResponseCode)
}

// A display preference must never undo an outcome.
//
// The verifier's preference endpoint used to read the whole context and write it
// back. The browser can send that while the user is deciding, so a decline - or a
// presentation completing - landed between the read and the write, and the write
// put the session back the way it had been read: pending, and open to a further
// presentation. ClaimOutcome exists so the first outcome wins; writing only the
// preference fields is what keeps a preference from being the second.
//
// This one states the contract and passes either way - a read that happens after
// the claim reads the outcome. TestSetDisplayPreferencesRacingAnOutcome below is
// the guard: it is what fails when the read-modify-write comes back.
func TestSetDisplayPreferencesKeepsTheOutcome(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(5 * time.Minute)

	const sessionID = "preference-session"
	require.NoError(t, store.Save(ctx, &AuthorizationContext{
		SessionID: sessionID,
		State:     "preference-state",
		Status:    SessionStatusAwaitingPresentation,
	}))

	declined := &AuthorizationContext{
		SessionID: sessionID,
		State:     "preference-state",
		Status:    SessionStatusError,
		Error:     "access_denied",
	}
	won, err := store.ClaimOutcome(ctx, declined)
	require.NoError(t, err)
	require.True(t, won)

	followsRedirect := true
	require.NoError(t, store.SetDisplayPreferences(ctx, sessionID, true, &followsRedirect))

	stored, err := store.GetByID(ctx, sessionID)
	require.NoError(t, err)
	assert.True(t, HasOutcome(stored), "the decline must survive a preference written after it")
	assert.Equal(t, SessionStatusError, stored.Status)
	assert.Equal(t, "access_denied", stored.Error)
	assert.True(t, stored.ShowCredentialDetails, "and the preference must land")
	assert.True(t, stored.WalletFollowsRedirect)
}

// The same thing without the ordering handed to it: preference writes racing a
// claim, the outcome recorded somewhere in the middle of them.
func TestSetDisplayPreferencesRacingAnOutcome(t *testing.T) {
	ctx := context.Background()

	for round := range 16 {
		store := NewMemoryStore(5 * time.Minute)
		sessionID := fmt.Sprintf("racing-preference-%d", round)
		require.NoError(t, store.Save(ctx, &AuthorizationContext{
			SessionID: sessionID,
			State:     sessionID,
			Status:    SessionStatusAwaitingPresentation,
		}))

		var start sync.WaitGroup
		var done sync.WaitGroup
		start.Add(1)
		done.Add(2)

		go func() {
			defer done.Done()
			start.Wait()
			for range 64 {
				assert.NoError(t, store.SetDisplayPreferences(ctx, sessionID, true, nil))
			}
		}()
		go func() {
			defer done.Done()
			start.Wait()
			won, err := store.ClaimOutcome(ctx, &AuthorizationContext{
				SessionID: sessionID,
				State:     sessionID,
				Status:    SessionStatusError,
				Error:     "access_denied",
			})
			assert.NoError(t, err)
			assert.True(t, won, "nothing else claims this session")
		}()

		start.Done()
		done.Wait()

		stored, err := store.GetByID(ctx, sessionID)
		require.NoError(t, err)
		require.True(t, HasOutcome(stored), "round %d: the outcome must survive the preferences written around it", round)
	}
}

// And a preference write must not race a caller that is holding the context
// Get handed it.
//
// Get returns the STORED pointer - that is deliberate, and documented on
// GetSnapshot - so the verification handlers copy the whole struct out of it
// (`updated := *authCtx`) with no lock of the store's. A preference write that
// assigned into that same struct would be an unsynchronised write beside an
// unsynchronised read: a Go data race, whose result is undefined rather than
// merely stale.
//
// Only -race can see this. Without it the test passes either way, which is why
// the reader copies the whole struct rather than asserting on a value.
func TestSetDisplayPreferencesDoesNotRaceAReaderHoldingTheContext(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(5 * time.Minute)

	const sessionID = "preference-reader-session"
	require.NoError(t, store.Save(ctx, &AuthorizationContext{
		SessionID: sessionID,
		State:     "preference-reader-state",
		Status:    SessionStatusAwaitingPresentation,
	}))

	held, err := store.Get(ctx, &AuthorizationContext{SessionID: sessionID})
	require.NoError(t, err)

	var start sync.WaitGroup
	var done sync.WaitGroup
	start.Add(1)
	done.Add(2)

	go func() {
		defer done.Done()
		start.Wait()
		for range 256 {
			// What the verification handlers do with the context they
			// read before verification ran.
			snapshot := *held
			_ = snapshot.WalletFollowsRedirect
		}
	}()
	go func() {
		defer done.Done()
		follows := true
		start.Wait()
		for range 256 {
			assert.NoError(t, store.SetDisplayPreferences(ctx, sessionID, true, &follows))
		}
	}()

	start.Done()
	done.Wait()

	stored, err := store.GetByID(ctx, sessionID)
	require.NoError(t, err)
	assert.True(t, stored.WalletFollowsRedirect, "and the preference still lands")
}

// dcqlWithParam builds a query distinguishable by both its return name
// and a req param literal that only the exact copy can carry.
func dcqlWithParam(returns, literal string) *openid4vp.DCQL {
	return &openid4vp.DCQL{Credentials: []openid4vp.CredentialQuery{{
		ID: "nym", Format: openid4vp.FormatZkpReq,
		Meta: openid4vp.MetaQuery{DoctypeValue: "eu.europa.ec.eudi.nym_auth.1"},
		Req: []openid4vp.ReqItem{{
			FnID: openid4vp.FunctionPseudonym, Return: returns,
			Params: map[string]any{"p": json.Number(literal)},
		}},
	}}}
}

// assertQueryIs compares two queries as JSON text, byte for byte.
//
// Not JSONEq: that decodes both sides into interface{}, where every
// number becomes a float64, and a req param rounded from
// 123456789012345678901234567890 to 1.2345678901234568e+29 compares
// equal to the literal it lost. Rounding a req param is the defect
// these tests exist to catch, so the comparison has to be the one that
// can see it. Both sides come from json.Marshal of the same struct
// type, so field order is fixed and string equality is well defined.
func assertQueryIs(t *testing.T, want, got *openid4vp.DCQL, msg string) {
	t.Helper()
	wantJSON, err := json.Marshal(want)
	require.NoError(t, err)
	gotJSON, err := json.Marshal(got)
	require.NoError(t, err)
	assert.Equal(t, string(wantJSON), string(gotJSON), msg)
}
