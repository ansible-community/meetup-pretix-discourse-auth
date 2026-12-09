# Future Work

## Completed

- [x] Detect RTBF accounts using Discourse's exact `@anonymized.invalid` email suffix; callback tests cover this check.
- [x] Declare `requests` as a runtime dependency in `pyproject.toml`.
- [x] Resolve the misindented `# 8. Team Sync` comment; that comment is no longer present.

## Security Hardening

The plugin validates HTTPS, expires and atomically consumes nonces after ten minutes, requires a working Discourse Admin API key, uses DiscourseConnect's signed 2FA assertion for organiser claims, and wraps team membership updates in a transaction. Pretix alone controls staff access. Organiser groups must match `^meetup-organisers-([a-z]+)$`, and every claimed group must resolve to one provisioned Pretix team.

### Active session invalidation
When the enrichment API detects a user is silenced/suspended, invalidate their existing pretix sessions (via Django's session framework) rather than only blocking new logins.

## Features

### Per-team permission mapping
Review whether Pretix needs additional per-team permissions beyond the currently hardcoded order-read and check-in permissions provisioned by the tooling repository.

### Webhook-driven sync
Instead of only syncing at login time, subscribe to Discourse webhook events (user group changes, suspensions, anonymizations) to update pretix state in near-real-time. This closes the "stale until next login" gap.

### User profile sync
Sync additional Discourse profile fields (avatar, locale, timezone) to pretix user profiles. Useful for personalization and for meetup organizers seeing attendee info.

### Logout / single sign-out
Implement Discourse's logout webhook or DiscourseConnect logout URL so that logging out of Discourse also ends the pretix session (and vice versa).

### Dry-run / audit mode
Add a mode that logs what team changes *would* happen without applying them. Useful for initial deployment to verify the group-to-team mapping is correct before going live.

### Admin dashboard widget
Show SSO sync status in the pretix admin: last sync time per user, group-to-team mapping overview, users blocked by policy, and API connectivity health.

## Testing

### Continue security test coverage
The callback has unit coverage for its primary signature, nonce, rate-limit, moderation, 2FA, UTF-8, and API failure decisions. Add focused unit cases when security policy changes, especially for team reconciliation and configuration validation. Keep external services mocked; live Discourse tests are not required for the callback unit suite.

### Integration test with Discourse
Set up a test Discourse instance (or mock the SSO protocol end-to-end) to verify the full login flow, including edge cases like changed emails and group membership changes between logins.

## Code Quality

### Move config to per-organizer settings
Module-level config means all organizers share one Discourse instance. For multi-tenant pretix deployments, config should be per-organizer or per-event, stored in pretix's settings framework rather than `pretix.cfg`.
