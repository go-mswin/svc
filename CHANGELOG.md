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
- Second review fixes: after a requested stop the SCM always gets exit code 0
  and `Run` returns nil only for nil or a plain `context.Canceled` (no
  multi-error); the exit-code choice is a platform-neutral, tested function;
  `ValidateSDDL` requires administrators to keep WRITE_DAC, DELETE,
  SERVICE_CHANGE_CONFIG, SERVICE_STOP and SERVICE_QUERY_STATUS, and refuses a
  Deny before they hold them; docs on the failure-actions flag (next system
  start), the event-source rollback and calling `ready` promptly.
