// SPDX-License-Identifier: Apache-2.0

// Package accounts manages accounts and browser sessions.
// Run Migrate explicitly on an application-owned pool. Pass NewPostgres
// and application policies to New, then mount Service.Handler behind TLS.
// Use NewWithTOTP with versioned keys to enable second factors. Handle
// *ChallengeRequired with CompleteLogin before treating a login as successful.
// Call Service.WithPasskeys before Handler to enable registration and
// discoverable login. Keep the ceremony cookie separate from the session.
// Service.WithOIDC enables trusted issuers. Register each fixed callback
// and use StartOIDCLink only after sign-in. Treat provider login as a first
// factor and check admission independently of provider email.
// Service.SignInVerifiedIdentity accepts identities verified by the app.
// Config.AllowLoopbackHTTP permits local HTTP for invitation destinations and
// app-verified issuers only. Leave it off on servers.
// Use Service.SetSessionCookies after all factors pass. ProviderEmailVerified
// reports provider proof to Admit. Only TrustEmail enables its use for invitations.
// Config.IdleTimeout limits inactivity. Use CurrentPassive for polling.
// PasskeyConfig.RequireUserVerification applies to every assertion.
// PasskeyConfig.CounterRejected optionally reports verified counter failures
// after rollback. The caller still receives ErrUnauthorized.
// InvitationConfig.AcceptAddressed joins invited groups at first email signup.
// Service.DeleteAccountAsOperator requires trusted operator confirmation.
// Keep grants, provisioning URIs, challenges and codes private. Signup leaves email unverified.
// Use NewWithMail or Service.WithMail for confirmation and sign-in notices.
// Call Service.WithEmailSignIn after WithMail and before WithSignInPolicy
// for single-use links. Existing accounts need verified addresses. An
// admitted signup through a link creates a verified passwordless account.
// Enable PasswordReset only if mailbox access should allow password recovery.
// Supply bounded background dispatch and keep mail tokens private.
// Service.WithAPIKeys enables session-only key management. Give the
// creation secret to the owner once. Call Service.VerifyAPIKey for each
// permitted application operation. Email recovery revokes every key.
// Service.WithDeletion requires an idempotent app cleanup hook. With mail and a
// verified address DeleteAccount queues a link and ConfirmAccountDeletion
// revokes access. Otherwise explicit proof revokes access immediately. A recent
// sign-in alone suffices only for the link and only without another credential.
// DeletionConfig.Check can refuse both. RunPendingDeletions retries cleanup by
// UUID and releases identifiers only after success.
// After WithOIDC, Service.WithAppleRevocation stores encrypted Apple refresh
// tokens. RunPendingDeletions retries revocation for seven days after acceptance.
package accounts
