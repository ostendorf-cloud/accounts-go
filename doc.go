// SPDX-License-Identifier: Apache-2.0

// Package accounts manages password accounts and browser sessions.
// Run Migrate explicitly on an application-owned pool. Pass NewPostgres
// and application policies to New, then mount Service.Handler behind TLS.
// Treat credentials and grants as secrets. Email is unverified.
package accounts
