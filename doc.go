// SPDX-License-Identifier: Apache-2.0

// Package accounts manages password accounts and browser sessions.
// Run Migrate explicitly on an application-owned pool. Pass NewPostgres
// and application policies to New, then mount Service.Handler behind TLS.
// Use NewWithTOTP with versioned keys to enable second factors. Handle
// *ChallengeRequired with CompleteLogin before treating a login as successful.
// Keep grants, provisioning URIs, challenges and codes private. Email is unverified.
package accounts
