// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Account contains only the public identity.
type Account struct {
	ID    uuid.UUID
	Email string
}

// Credential includes private login data. A nil hash means no password.
type Credential struct {
	Account
	EmailKey     string
	PasswordHash *string `json:"-"`
}

// Session contains digests only. The store binds it to the supplied account.
type Session struct {
	ID                   uuid.UUID
	TokenHash, CSRFHash  [32]byte
	CreatedAt, ExpiresAt time.Time
}

// Store implementations return ErrUnauthorized for absent, stale or inactive
// credentials and ErrConflict for duplicate email keys. Create inserts both
// records atomically. Issue and ReplacePassword lock the active account and
// compare its hash with the supplied snapshot. ReplacePassword also checks
// the authorizing session and revokes all sessions in the same transaction.
// Every session insertion must also record full sign-in in the same
// transaction. Never infer freshness from the session alone.
type Store interface {
	// SignInSnapshot rechecks the live session and account in one snapshot.
	// Resolve the 32-byte cursor only within this account. Use nil Next at
	// the end. Order links by time, issuer and subject. Count all usable
	// identities and unused codes for the current confirmed enrollment.
	SignInSnapshot(context.Context, uuid.UUID, [32]byte, Clock, FirstFactors, int32, []byte) (MethodSnapshot, error)
	Create(context.Context, Credential, Session) error
	Find(context.Context, string) (Credential, error)
	Issue(context.Context, Credential, Session) error
	Active(context.Context, [32]byte, time.Time) (Credential, [32]byte, error)
	Revoke(context.Context, [32]byte, time.Time) error
	ReplacePassword(context.Context, Credential, [32]byte, string, Clock, Authorization) error
}

var (
	// ErrUnauthorized hides which credential failed.
	ErrUnauthorized = errors.New("authentication required")
	// ErrConflict indicates an API key limit, a duplicate email key or passkey,
	// an attempt to remove the last sign-in method or a mismatch between the
	// expected and actual email confirmation requirement for deletion.
	ErrConflict = errors.New("account or sign-in method conflict")
)

// TOTPStore extends Store. Issue must refuse confirmed factors even when the
// caller uses New. Serialize changes on the active account, compare the password
// snapshot, then lock the authorizing session and current enrollment. Check time
// under lock. Never retain a verifier. Commit failed attempts even on refusal.
// The fifth failure locks both proofs for 15 minutes across all operations.
// Preserve setup throttling when passkey removal or unlink cancels setup.
// Reset on success or lock expiry. Roll back all changes on storage errors.
type TOTPStore interface {
	Store
	// BeginEnrollment replaces only pending setup, preserving its throttle.
	BeginEnrollment(context.Context, Credential, [32]byte, Clock, SealedFactor, time.Time, Authorization) error
	// ConfirmEnrollment requires the initiating session before expiry. Spend
	// the step, retire the old factor, install the hashes, clear freshness and
	// revoke other sessions atomically. Reject setup without authorization.
	ConfirmEnrollment(context.Context, Credential, [32]byte, Clock, FactorVerifier, [][32]byte) error
	// StartChallenge returns false for an unenrolled account. Bind the digest
	// to the current enrollment and a SHA-256 digest of the password hash.
	StartChallenge(context.Context, Credential, [32]byte, Clock, time.Time) (bool, error)
	// ChallengeCredential supplies the identity for a fresh admission decision.
	ChallengeCredential(context.Context, [32]byte) (Credential, error)
	// Reject a password binding with ErrForbidden when login is disabled.
	// FinishChallenge rechecks binding and expiry, spends the proof, consumes
	// the challenge and inserts the session in a single transaction.
	FinishChallenge(context.Context, Credential, [32]byte, Clock, FactorVerifier, Session, SignInPolicy) error
	// DisableEnrollment spends the proof and retires the enrollment with all
	// its challenges and recovery codes in one transaction.
	DisableEnrollment(context.Context, Credential, [32]byte, Clock, Authorization) error
	ReplaceCodes(context.Context, Credential, [32]byte, Clock, Authorization, [][32]byte) error
}

// SealedFactor holds a versioned, account-bound authenticator secret.
type SealedFactor struct {
	Version    string
	Ciphertext []byte `json:"-"`
}

// FactorVerifier checks the locked secret and last step at the supplied time.
// A non-nil digest requires constant-time matching and spending an unused code.
// ErrUnauthorized counts as a failed proof. Other errors abort the transaction.
type FactorVerifier func(SealedFactor, int64, time.Time) (step int64, recovery *[32]byte, err error)

// Ceremony holds private state. Every non-login kind binds a live session.
type Ceremony struct {
	Binding              [32]byte
	Kind, RPID, Origin   string
	AccountID, SessionID uuid.UUID
	Data                 []byte `json:"-"`
	ExpiresAt            time.Time
}

// PasskeyStore serializes credential changes and grants under the active
// account lock. Recheck session validity under lock for management. Consume
// commits independently of validation. Authenticate must verify the locked
// key and commit its update with either a grant or a key-bound challenge.
// Return true only for a pending challenge. Never retain the verifier.
type PasskeyStore interface {
	Store
	SaveCeremony(context.Context, [32]byte, Ceremony, Clock, CeremonyAccess) error
	VerifyCredentialPasskey(context.Context, Credential, [32]byte, Clock, Ceremony, PasskeyAttempt) error
	ConsumeCeremony(context.Context, [32]byte) (Ceremony, error)
	// Passkeys returns the session ID and up to limit keys after the raw ID
	// in ascending byte order. A zero limit requests all registration exclusions.
	Passkeys(ctx context.Context, c Credential, hash [32]byte, clock Clock, after []byte, limit int32) (uuid.UUID, []Passkey, error)
	RegisterPasskey(context.Context, Credential, [32]byte, Clock, Ceremony, webauthn.Credential) (Passkey, error)
	RemovePasskey(context.Context, Credential, [32]byte, Clock, []byte, FirstFactors, Authorization) error
	PasskeyOwner(context.Context, []byte) (Credential, error)
	AuthenticatePasskey(context.Context, Credential, Clock, PasskeyAttempt, Session) (bool, error)
}

// PasskeyAttempt binds verification to the signed count, flags and deadline.
// A nil ChallengeHash disables pending challenges.
// For login, credential changes and deletion, call Verify with the locked
// credential and its current counter. Recheck ceremony and operation deadlines
// after verification. Return ErrUnauthorized on expiry. Otherwise roll back
// on verification failure and propagate the error after releasing the connection
// so the service can report a rejected counter.
type PasskeyAttempt struct {
	ID                    []byte
	Count                 uint32
	Verified, BackupState bool
	ExpiresAt             time.Time
	ChallengeHash         *[32]byte
	Verify                func(webauthn.Credential) error
}

// Identity is the exact OIDC ownership key.
type Identity struct{ Issuer, Subject string }

// OIDCAttempt binds one browser to a provider. Every non-login kind binds a session.
// SaveAttempt sets SessionID under lock. TakeAttempt preserves the state
// digest, kind and both timestamps. Only Apple omits Verifier.
type OIDCAttempt struct {
	State, Browser, Nonce, Config                         [32]byte
	Provider, Issuer, ClientID, RedirectURI, Kind, Method string
	Verifier                                              *string `json:"-"`
	AccountID, SessionID                                  uuid.UUID
	CreatedAt, ExpiresAt                                  time.Time
}

// OIDCStore commits consumption before exchange. Return ErrUnauthorized for
// unknown owners. Recheck account and ownership under lock on login and
// challenge completion. Link only under the original active session lock.
// CreateIdentity must insert the account, identity, session and full sign-in together.
// Both attachment operations save the supplied email in the same transaction.
// An empty email means the provider supplied no valid address.
type OIDCStore interface {
	Store
	SaveAttempt(context.Context, OIDCAttempt, Credential, [32]byte, Clock, CredentialOperation, Authorization) error
	VerifyCredentialIdentity(context.Context, Credential, Clock, OIDCAttempt, Identity, [32]byte) error
	// Recheck the remaining first factors under lock after removing the exact link.
	UnlinkIdentity(context.Context, Credential, [32]byte, Clock, Identity, FirstFactors, Authorization) error
	TakeAttempt(context.Context, string, [32]byte, [32]byte, time.Time) (OIDCAttempt, error)
	Owner(context.Context, Identity) (Credential, error)
	LinkTarget(context.Context, uuid.UUID) (Credential, error)
	LinkIdentity(context.Context, Credential, OIDCAttempt, Identity, string, Clock) error
	CreateIdentity(context.Context, Credential, Identity, string, Session) error
	LoginIdentity(context.Context, Credential, Identity, Clock, *[32]byte, Session) (bool, error)
}

// IdentityAttachStore is optional and serves AttachOIDCIdentity. AttachIdentity
// locks the active account and saves the identity with any email in the same
// transaction. Repeat calls for the same account succeed without a change.
// Return ErrUnauthorized for a missing or deleted account and ErrConflict when
// another account, including one pending deletion, holds the identity.
type IdentityAttachStore interface {
	AttachIdentity(context.Context, uuid.UUID, Identity, string, time.Time) error
}

// MailPurpose distinguishes mailbox proofs, recovery and informational notices.
type MailPurpose string

const (
	Confirmation  MailPurpose = "confirmation"
	PasswordReset MailPurpose = "password_reset"
	EmailSignIn   MailPurpose = "email_sign_in"
	NewSignIn     MailPurpose = "new_sign_in"
	// DeletionConfirmation carries the link that confirms an account deletion.
	DeletionConfirmation MailPurpose = "deletion"
	// DeletionCompleted has no token. It follows the erasure of the account.
	DeletionCompleted MailPurpose = "deletion_completed"
)

// MailLink binds a digest to one credential snapshot and delivery window.
type MailLink struct {
	Purpose              MailPurpose
	Digest               [32]byte
	CreatedAt, ExpiresAt time.Time
}

// MailStore is optional. IssueMail replaces the current link under the account
// lock after checking eligibility and, for confirmation, the session digest.
// RedeemMail rechecks the credential, address, proof state and expiry under
// lock, consumes once and verifies the address or sets the supplied password
// hash, ends all sessions and revokes every API key atomically, even when
// issuance is disabled. Return ErrUnauthorized for stale data.
// ReplacePassword must also remove outstanding reset and deletion links, and
// so must a reset. Confirming an address must remove deletion links issued
// before. IssueMail, MailCandidate and RedeemMail refuse DeletionConfirmation.
type MailStore interface {
	MailAddress(context.Context, uuid.UUID) (string, bool, error)
	IssueMail(context.Context, Credential, MailLink, [32]byte, Clock) error
	MailCandidate(context.Context, [32]byte, MailPurpose, time.Time) (Credential, error)
	ForgetMail(context.Context, [32]byte) error
	RedeemMail(context.Context, Credential, [32]byte, MailPurpose, string, Clock) error
}

// APIKeyStore extends Store for WithAPIKeys. Serialize management on the
// active account, then lock and recheck the session with the supplied clock.
// Count all unrevoked keys under that lock. Return ErrConflict at capacity.
// Candidate and use must reject inactive accounts and revoked keys.
// Use must recheck ownership, scope, digest and expiry before recording use.
// Mail stores must revoke all account keys atomically on password reset.
type APIKeyStore interface {
	SaveAPIKey(context.Context, Credential, [32]byte, Clock, APIKey, [32]byte, int, Authorization) error
	APIKeys(context.Context, Credential, [32]byte, Clock, uuid.UUID, int32) ([]APIKey, error)
	RemoveAPIKey(context.Context, Credential, [32]byte, Clock, uuid.UUID) error
	APIKeyCandidate(context.Context, [32]byte) (Account, APIKey, error)
	UseAPIKey(context.Context, Account, APIKey, [32]byte, time.Time) error
}

// DeletionIntent carries one deletion request. Use keyed literals. Exactly one
// of Password, Challenge and a positive MaxAge names the proof. Return
// ErrInvalid for any other combination. Password means the service verified the
// supplied password snapshot. MaxAge asks the store to check a recent full
// sign-in as described by RecentDeletionStore and excludes Factor. A nil Link
// means mail is off. Never retain Factor, FirstFactors or Check.
type DeletionIntent struct {
	ExpectedEmailConfirmationRequired *bool
	Password                          bool
	Challenge                         *[32]byte
	MaxAge                            time.Duration
	// FirstFactors describes the installation without email sign-in.
	FirstFactors FirstFactors
	Factor       FactorVerifier
	Link         *MailLink
	Check        DeletionCheck
}

// DeletionCheck runs app policy inside the transaction that locks the account.
// Roll back everything on any error and return that error unchanged.
type DeletionCheck func(ctx context.Context, tx pgx.Tx, accountID uuid.UUID) error

// DeletionStore binds verified first factors to the initiating live session.
// Lock the active credential before the session or the link. Recheck ownership,
// expiry and any required factor under lock.
type DeletionStore interface {
	VerifyDeletionPasskey(context.Context, Credential, [32]byte, Clock, uuid.UUID, PasskeyAttempt) error
	VerifyDeletionIdentity(context.Context, Credential, Clock, OIDCAttempt, Identity, [32]byte) error
	// RequestDeletion refuses an intent without exactly one proof. It spends the
	// proof, then runs Check, then rechecks every expiry. Support for MaxAge is
	// optional, see RecentDeletionStore. Under the account lock, compare a
	// non-nil ExpectedEmailConfirmationRequired with whether Link is non-nil and
	// the address is verified. On mismatch, roll back the transaction and return
	// ErrConflict before taking either path. With a link and a verified address
	// it replaces only the deletion link of this account and returns true.
	// Otherwise explicit proof disables access, invalidates flows, revokes all
	// sessions and keys and records one pending request. All of it is one
	// transaction. Failed factor attempts still count.
	RequestDeletion(context.Context, Credential, [32]byte, Clock, DeletionIntent) (confirm bool, err error)
	// DeletionState reports whether the active account has a verified address
	// and whether a live link waits for confirmation.
	DeletionState(context.Context, uuid.UUID, time.Time) (verified, pending bool, err error)
	// WithdrawDeletion rechecks the session under lock and removes only the
	// deletion link of the account. It succeeds without a link.
	WithdrawDeletion(context.Context, Credential, [32]byte, Clock) error
	// DeletionCandidate reads the account and expiry behind a live link without
	// spending it. Return ErrUnauthorized for every unusable link.
	DeletionCandidate(context.Context, [32]byte, time.Time) (Credential, time.Time, error)
	// ConfirmDeletion locks the account, then the link. It checks the active
	// account, verified address, digest and exclusive expiry before and after
	// the check, then spends the link and disables the account like RequestDeletion.
	ConfirmDeletion(context.Context, Credential, [32]byte, Clock, DeletionCheck) error
	// PendingDeletions returns at most limit rows ordered by request time then
	// UUID, strictly after the cursor. A nil cursor starts the first page.
	PendingDeletions(context.Context, *DeletionRequest, int32) ([]DeletionRequest, error)
	// CompleteDeletion atomically erases a disabled account and completes the
	// locked request. Only the call that commits the erasure returns the verified
	// address. It is empty for an unverified address or a completed request.
	CompleteDeletion(context.Context, uuid.UUID, time.Time) (recipient string, err error)
}

// RecentDeletionStore is optional. It promises that RequestDeletion handles a
// positive DeletionIntent.MaxAge. Without it the service refuses a request
// without explicit proof. Under the account and session locks, apply in order:
//
//   - Return ErrUnauthorized for an expired or revoked session.
//   - Return ErrInvalid if a password is stored, even with password login
//     disabled, or if FirstFactors leaves a usable passkey or linked issuer.
//   - Return ErrFreshAuthenticationRequired unless this session has a full
//     sign-in no older than MaxAge, including every required factor.
//   - Run Check, read Clock again and repeat the session and sign-in checks.
//   - Compare ExpectedEmailConfirmationRequired and return ErrConflict on mismatch.
//   - Return ErrInvalid without a Link or a verified address.
//
// Then save the link and return true. Never disable the account on this path.
// A wrapper that embeds DeletionStore does not inherit the marker. Implement it
// only after forwarding the whole intent and adding any further issuers that
// the app accepts for sign-in to FirstFactors.
type RecentDeletionStore interface{ SupportsRecentDeletion() }

// CeremonyAccess binds signed-in starts to the admitted session. Save
// authorization with the ceremony and require its binding again at finish.
type CeremonyAccess struct {
	Credential    Credential
	SessionHash   [32]byte
	Operation     CredentialOperation
	Authorization Authorization
}

// TenantStore promises to evaluate FirstFactors.UsableIssuer on every stored
// issuer in snapshots and under lock when removing links or passkeys.
type TenantStore interface{ SupportsTenantIssuers() }

// FirstFactors describes the installation. Evaluate Issuers at snapshot time
// or after locking for removal. A nil callback means no usable issuers.
type FirstFactors struct {
	Password, Passkey, EmailSignIn bool
	Issuers                        func(time.Time) []string
	UsableIssuer                   func(string, time.Time) bool
}

// IdentityLink holds the original attachment metadata.
type IdentityLink struct {
	Identity
	Email    *string
	LinkedAt time.Time
}

// MethodSnapshot counts usable links across every page. OtherMethod means
// an enabled, usable password, a parseable key with passkeys enabled, or
// enabled email sign-in for an active account with a verified current address.
type MethodSnapshot struct {
	PasswordSet, TOTPEnabled, OtherMethod bool
	RecoveryCodesRemaining, UsableLinks   int64
	Issuers                               []string
	Links                                 []IdentityLink
	Next                                  []byte
}

// Remains excludes one usable link for previews. After a locked deletion
// the stored count already excludes the target.
func (m MethodSnapshot) Remains(excludeUsable bool) bool {
	return m.OtherMethod || m.UsableLinks > 1 || m.UsableLinks == 1 && !excludeUsable
}

// ProfileStore reads active accounts only. Writes lock the account and then
// the initiating session, recheck ownership, revocation and expiry using Clock,
// and return the resulting profile in the same transaction. ReadPicture must
// reject absent and stale versions with ErrPictureMissing.
type ProfileStore interface {
	ReadProfile(context.Context, uuid.UUID) (Profile, error)
	ReadPicture(context.Context, uuid.UUID, uuid.UUID) ([]byte, error)
	ExportProfile(context.Context, uuid.UUID) (ProfileExport, error)
	ProfileWriter
}

// ProfileWriter performs the transactional writes described by ProfileStore.
type ProfileWriter interface {
	SaveDisplayName(context.Context, Credential, [32]byte, Clock, *string) (Profile, error)
	SavePicture(context.Context, Credential, [32]byte, Clock, []byte, *uuid.UUID) (Profile, error)
}

// MobileProfileStore is required for bearer profile writes. Return a writer
// scoped to this request, or nil to deny it. In the ProfileStore transaction,
// lock the generation matching accessHash in the initiating session after
// locking the session. Use Clock under lock to reject rotation, access or
// session expiry and idle timeout (zero disables idle expiry). Return
// ErrUnauthorized without writing on any failed authorization check.
type MobileProfileStore interface {
	MobileProfileWriter(accessHash [32]byte, idleTimeout time.Duration) ProfileWriter
}

// ProfileIdentityStore creates the account, identity, optional profile and
// session atomically. Required when both profiles and OIDC are enabled.
type ProfileIdentityStore interface {
	CreateIdentityWithProfile(context.Context, Credential, Identity, string, Session, *string) error
}

// OIDCReturn holds the binding and verified outcome for a single browser trip.
// SessionHash is zero when login began without a session cookie.
type OIDCReturn struct {
	ProfileSeed *ProfileSeed `json:"-"`
	AppleToken  *AppleToken  `json:"-"`
	// EmailVerified records provider proof for Email, separate from mailbox verification.
	EmailVerified bool
	ID            uuid.UUID
	Attempt       OIDCAttempt
	Path, Phase   string
	SessionHash   [32]byte
	Operation     CredentialOperation
	Identity      Identity
	Email         string
}

// OIDCReturnStore is required only by WithOIDCReturn. SaveReturn saves both
// records atomically. TakeAttempt must exclude these attempts. ClaimReturn
// consumes the attempt before exchange. FinishReturn accepts one transition
// from verifying and caps retrieval at one minute and the attempt deadline.
// FindReturn reads a live terminal result. TakeReturn must atomically match
// its binding and spend it before account work. Misses return ErrUnauthorized.
type OIDCReturnStore interface {
	OIDCStore
	SaveReturn(context.Context, OIDCReturn, Credential, Clock, CredentialOperation, Authorization) error
	ClaimReturn(context.Context, string, [32]byte, [32]byte, time.Time) (OIDCReturn, error)
	FinishReturn(context.Context, OIDCReturn, time.Time) error
	FindReturn(context.Context, uuid.UUID, [32]byte, time.Time) (OIDCReturn, error)
	TakeReturn(context.Context, OIDCReturn, time.Time) error
	LoginReturnIdentity(context.Context, Credential, Identity, Clock, *[32]byte, Session, time.Time) (bool, error)
}

// MicrosoftImportStore supports trusted client and subject reservations.
// A zero import ID means no reservation. Recheck the reservation and absence
// of a concrete owner under the active account lock. Only the latest challenge
// may consume it, together with the original metadata and a new session.
// FinishMicrosoftChallenge also handles ordinary challenges like FinishChallenge.
// Its predicate checks the current client and concrete issuer.
type MicrosoftImportStore interface {
	// An empty client checks for a subject reserved by any client.
	// Only the built-in provider flow may convert a reservation.
	MicrosoftReservation(context.Context, string, string) (importID, accountID uuid.UUID, err error)
	LoginMicrosoftImport(context.Context, Credential, uuid.UUID, string, Identity, Clock, *[32]byte, Session, time.Time) (bool, error)
	FinishMicrosoftChallenge(context.Context, Credential, [32]byte, Clock, FactorVerifier, Session, SignInPolicy, func(string, string) bool) error
}

// EmailSignInTarget fixes the identity admitted for a link. Signup distinguishes
// a free address with a proposed UUID from an existing verified account.
type EmailSignInTarget struct {
	Account
	EmailKey string
	Signup   bool
}

// EmailSignInStore is optional. ResolveEmailSignIn returns a zero account only
// for an unreserved key. Refuse deleted or unverified owners with ErrUnauthorized.
// IssueEmailSignIn locks the owner first, rechecks eligibility and retains the
// newest (CreatedAt, UUIDv7) marker even after consumption or failed delivery.
// ForgetEmailSignIn invalidates only the supplied digest. RedeemEmailSignIn
// rechecks target, verification, exclusive expiry and unused digest under lock.
// Atomically consume with verified passwordless creation and session, existing
// session or a challenge bound to the current enrollment and verified address.
// Return true only for a challenge. A nil challenge digest forbids that path.
// Return ErrUnauthorized for stale proofs. Invalidate on address changes or deletion.
type EmailSignInStore interface {
	ResolveEmailSignIn(context.Context, string) (Account, error)
	IssueEmailSignIn(context.Context, EmailSignInTarget, uuid.UUID, MailLink, Clock) error
	ForgetEmailSignIn(context.Context, [32]byte) error
	EmailSignInCandidate(context.Context, [32]byte, time.Time) (EmailSignInTarget, error)
	RedeemEmailSignIn(context.Context, EmailSignInTarget, [32]byte, Clock, *[32]byte, Session) (bool, error)
}

// InvitationStore runs work with the migrated accounts schema and a Store
// bound to the same read-committed transaction, including enabled extensions.
// Roll back on any callback error. Never retain the callback or transaction.
type InvitationStore interface {
	InvitationTransaction(context.Context, func(pgx.Tx, Store, string) error) error
}

// IdleSessionStore supports Config.IdleTimeout. The times are now and the
// exclusive cutoff for the last use (creation until the first touch).
// Both methods return ErrUnauthorized for revoked, expired or idle sessions.
type IdleSessionStore interface {
	// ActiveSession also returns the last recorded use.
	ActiveSession(context.Context, [32]byte, time.Time, time.Time) (Credential, [32]byte, time.Time, error)
	// TouchSession rechecks liveness and advances the last use atomically.
	TouchSession(context.Context, [32]byte, time.Time, time.Time) error
}

// OperatorDeletionStore supports trusted server deletion.
type OperatorDeletionStore interface {
	// DeleteAsOperator locks the account, checks policy and queues cleanup
	// atomically. An unknown ID returns ErrUnauthorized.
	DeleteAsOperator(context.Context, uuid.UUID, Clock, DeletionCheck) error
}

// AppleTokenStore binds token writes to the same transaction as the identity.
// The Store passed to InvitationTransaction must also implement AppleTokenStore.
// Preserve OIDCReturn.AppleToken through redirect completion. Keep tokens on
// unlink. CompleteDeletion must check for remaining tokens under lock, refuse
// erasure before seven days and otherwise erase them atomically, returning
// ErrAppleRevocationAbandoned with the usual recipient only after commit.
type AppleTokenStore interface {
	InvitationStore
	// SaveAppleToken replaces the token only for the active identity owner.
	SaveAppleToken(context.Context, uuid.UUID, AppleToken, time.Time) error
	// DeletionAppleTokens lists up to 100 tokens in ID order for a disabled
	// account with an open deletion request.
	DeletionAppleTokens(context.Context, uuid.UUID) ([]AppleToken, error)
	// EraseAppleToken matches account, token ID and exact ciphertext.
	EraseAppleToken(context.Context, uuid.UUID, AppleToken) error
}

// MobileStore is optional. ApplyMobile releases the lookup connection before
// calling Admit once, except for revoke or known refresh replay. Lock and
// recheck the account, session and grant in order, including expiry, idle
// time and bindings. Apply the saved decision only after validating the
// request and handling revocation, before touching or issuing credentials.
// On refresh replay commit revocation before returning ErrUnauthorized.
// Prune expired codes on code issue and expired families on pair issue,
// including rotation. Keep spent refresh digests through family expiry.
// Roll back all other failures. See postgres_mobile.go for the transitions.
type MobileStore interface {
	ApplyMobile(context.Context, MobileRequest) (MobileResult, error)
}

// MobileOperation identifies the kind of digest in MobileRequest.Input.
type MobileOperation uint8

const (
	MobileAuthorize MobileOperation = iota + 1 // browser session
	MobileExchange                             // authorization code
	MobileAccess                               // access token
	MobileRotate                               // refresh token
	MobileRevoke                               // refresh token
)

// MobileRequest contains only digests and public metadata. Challenge is
// the decoded S256 value on authorization and the verifier hash on exchange.
// Only MobileAuthorize requires unexpired sign-in proof for the browser
// session aged zero through FreshAuthMaxAge after checking CSRF under lock.
// Otherwise return ErrFreshAuthenticationRequired.
// Registered runs under lock. Lifetime caps new families.
type MobileRequest struct {
	Operation                                     MobileOperation
	Input, CSRF, Challenge, Code, Access, Refresh [32]byte
	ClientID, RedirectURI                         string
	Clock                                         Clock
	IdleTimeout, Lifetime, FreshAuthMaxAge        time.Duration
	Registered                                    func(string) bool
	Admit                                         func(context.Context, Account) bool
}

// MobileResult is for trusted storage callers. SessionHash identifies the
// dedicated session for write-time checks. Never expose it to clients.
type MobileResult struct {
	Credential                 Credential
	SessionID                  uuid.UUID
	SessionHash                [32]byte
	AccessExpiresAt, ExpiresAt time.Time
}

// SessionManagementStore reads live sessions in one passive snapshot and
// rechecks the caller under lock before revoking the owner's sessions.
type SessionManagementStore interface {
	SessionSnapshot(context.Context, uuid.UUID, [32]byte, Clock, time.Duration, int32, []byte) (SessionPage, error)
	RevokeSessions(context.Context, Credential, [32]byte, Clock, time.Duration) error
}

// LogoutOthersStore revokes the account's other sessions after rechecking
// the caller under lock. The digest identifies the session to keep.
type LogoutOthersStore interface {
	RevokeOtherSessions(context.Context, Credential, [32]byte, Clock, time.Duration) error
}

// ProfileUpdateStore saves only present fields and reads back under the
// same account and session locks as SaveDisplayName. Recheck the supplied
// idle timeout under lock when it is positive.
type ProfileUpdateStore interface {
	SaveProfile(context.Context, Credential, [32]byte, Clock, time.Duration, ProfileUpdate) (Profile, error)
}

// ProfileSeed contains optional presentation claims from a verified login.
// A picture URL still requires independent source approval by the adapter.
type ProfileSeed struct {
	GivenName  *string `json:"-"`
	FamilyName *string `json:"-"`
	Name       *string `json:"-"`
	PictureURL *string `json:"-"`
}

func (ProfileSeed) String() string { return "[profile seed]" }

// SeedIdentityStore creates an admitted account after spending the return.
// The optional callback may only do database work in the supplied transaction.
// Never invoke it on an existing login, link, proof or race fallback.
type SeedIdentityStore interface {
	CreateIdentityWithSeed(context.Context, Credential, Identity, string, Session, PreparedProfile, func(context.Context, pgx.Tx, Account) error) error
}

// EmailPasskeyStore enforces the email policy under the account lock, including
// on transaction-bound stores. Redemption reports pending TOTP and passkey in
// that order. Legacy redemption must refuse accounts that require a passkey.
type EmailPasskeyStore interface {
	RedeemEmailWithPasskeys(ctx context.Context, target EmailSignInTarget, link [32]byte, clock Clock, challenge [32]byte, totpAvailable, invited bool, g Session) (totpPending, passkeyPending bool, err error)
	EmailPasskeyOwner(context.Context, [32]byte) (Credential, error)
	EmailPasskeySnapshot(context.Context, uuid.UUID, [32]byte, Clock, FirstFactors, int32, []byte) (MethodSnapshot, bool, [][]byte, error)
	// DiscardEmailCeremony clears only the matching browser digest on refusal.
	// An absent digest is a no-op. Keep the pending login and staged key.
	DiscardEmailCeremony(context.Context, [32]byte, Clock) error
	ApplyEmailPasskey(context.Context, Credential, Clock, EmailPasskeyStep) error
}

// EmailPasskeyStep describes one atomic transition. A store calls Begin with
// eligible IDs or Finish with persisted state after consuming the browser
// digest. Publish staged credentials only with the final session.
// For settings, check IdleTimeout under lock. Zero disables idle expiry.
type EmailPasskeyStep struct {
	Action                                             string
	SessionHash, Challenge, Browser, NextBrowser, Code [32]byte
	Target                                             []byte
	MaxAge, IdleTimeout                                time.Duration
	Begin                                              func([][]byte) ([]byte, error)
	Finish                                             func([]byte, time.Time) (PasskeyAttempt, *webauthn.Credential, []byte, error)
	Factor                                             FactorVerifier
	Grant                                              Session
	Codes                                              func() [][32]byte
}
