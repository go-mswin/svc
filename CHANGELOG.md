# Changelog

## Unreleased

- README: 1062 is mapped too (to `ErrNotRunning`); 1052 depends on whether the
  service accepts stop, not on START_PENDING itself; event-source creation on
  the real EventLog key is listed as unverified. No code change.

## v0.2.0

- New `IsService() (bool, error)`: the test `Run` uses (x/sys
  `svc.IsWindowsService`); false, nil off Windows.
- New `Recovery.CrashOnly`: `Install` leaves the non-crash failure-actions flag
  unset, so a handler error or recovered panic never restarts the service.
  Refused with `ErrInvalid` with `Disabled` or without a restart action. The
  zero value keeps the v0.1.1 behaviour.
- Corrected the `ValidateSDDL` doc comment about SCM rights.
- `Install` adopts an existing event source whose values, as read, match what it
  writes (an orphan of `sc.exe delete` or a half-done `Uninstall`); any
  difference is refused and the source left untouched; a rollback removes only
  a source this call created. `Uninstall` of a missing service still fails and
  does not delete the source.
- `Uninstall` and `Stop` wait for STOPPED when the service is already in
  STOP_PENDING (ERROR_SERVICE_CANNOT_ACCEPT_CTRL, 1061, is now mapped); timeout
  gives `ErrTimeout` with the state, without deleting.
- A recovered handler panic keeps its stack in the error `Run` returns; doc on
  its interaction with `CrashOnly`.
- Review fixes: `Uninstall` and `Stop` query once more before returning
  `ErrTimeout` (a blocked stop call is not a timeout if the service stopped);
  the README states which error each state gives for stop (1061 only in
  STOP_PENDING), that `Uninstall` removes an adopted source, that adoption
  compares values and not the key's DACL, and what a panic stack discloses.
- `DefaultSDDL` doc cites the Microsoft SDDL pages; it is the DACL `Install`
  applies, not the SCM default.

## v0.1.1

- The event source created by `Install` is removed again when a later value
  write fails; an existing source is never touched, and the refusal names it.
  The registry parent key is opened with CREATE_SUB_KEY only. README and comment
  corrections (SYSTEM alone suffices for the administrator minimum, panics need
  the non-crash flag, reboot condition). Fuzz oracles cover `%`, the stream
  colon and a leading Deny.

## v0.1.0 (2026-12-19)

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
