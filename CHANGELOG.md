# Changelog

## Unreleased

- First implementation: `Run`, `Install`, `Uninstall`, `Start`, `Stop`,
  `Status`, event-log `slog.Handler`, validators. Not yet run on a real
  Windows host.
- Review fixes: the failure-actions-on-non-crash-failures flag is set when a
  restart action is configured; `Install` rolls back the event source it
  registered; `ValidateSDDL` refuses DELETE and lockout orderings; `%` and
  stream colons refused in paths; sub-second reset periods refused; a joined
  `context.Canceled` no longer hides a real handler error.
