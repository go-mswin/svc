# svc

[![ci](https://github.com/go-mswin/svc/actions/workflows/ci.yml/badge.svg)](https://github.com/go-mswin/svc/actions/workflows/ci.yml)

A Go library for writing and managing Windows services. It replaces the
hand-wired `golang.org/x/sys/windows/svc` code each program otherwise carries:
one `Run`, one `Install`, safe defaults, every input validated.

```go
err := svc.Run("MyService", func(ctx context.Context, ready func()) error {
    // initialise, then tell the SCM we are running
    ready()
    <-ctx.Done() // Stop / Shutdown, or Ctrl+C in console mode
    return nil
})
```

Consumers: svd (go-supervise/supervisor, Windows port P3), the claimward
helper, go-authn/fidobroker.

Scope: a thin SCM layer only: the dispatcher, install with a secure DACL, the
event log. No process supervision and no restart logic beyond the SCM's own
recovery actions; that belongs to the consumer (svd).

## Honest status

**Nothing in this repository has yet run on a real Windows host.** The Windows
CI lane runs read-only tests (`Status` of a missing service,
`IsWindowsService`, SDDL samples through `SecurityDescriptorFromString`, the
service adapter) and one that creates, writes and deletes a scratch registry
key under HKCU to test the event-source reader. It never creates, starts or
deletes a service, and never touches the real EventLog key. Everything else
is tested on macOS and Linux through seams (fake service manager, fake service,
fake event sink) to 100 % statement coverage, and the package cross-compiles for
windows/amd64, arm64 and 386.

Specifically unverified:

- `CreateService` with the virtual account `NT SERVICE\<Name>` and a NULL
  password (documented to work for virtual accounts, not tried here);
- that a handler that errors or panics is restarted: the package sets the
  failure-actions-on-non-crash-failures flag, which Microsoft documents as taking
  effect the next time the system is started, so on a freshly installed
  service a handler that returns an error or panics may not be restarted until
  Windows has been rebooted (a handler panic is recovered and reported as exit
  code 1, so it needs the flag; only a process death, such as a panic in another
  goroutine, is covered by the recovery actions without it); the restart itself
  was not seen;
- event-source creation and adoption on the real EventLog registry key (the
  reader is tested on a scratch HKCU key only), and the wait on a service in
  STOP_PENDING, which no real service has exercised;
- `SetServiceObjectSecurity` (called through a lazy `advapi32` proc, since
  x/sys has no wrapper) and `ChangeServiceConfig2` level 6 (required
  privileges, same reason);
- the event-log handler against a real event log.

Treat v0.x as unproven until a Windows run is recorded here.

## API

| Function | Purpose |
|---|---|
| `Run(name, Handler)` | Run under the SCM; console mode (Ctrl+C) when not a service. |
| `IsService()` | Whether the process runs under the SCM (what `Run` decides on); false off Windows. |
| `Install(Config)` | Create the service, recovery, DACL, event source, privileges; roll back on failure. |
| `Uninstall(name, timeout)` | Stop, poll every 300 ms, tolerate "not active", delete. |
| `Start(name, args...)`, `Stop(name, timeout)` | Control. |
| `Status(name)` | Returns `ServiceStatus` (state, PID, exit codes). |
| `NewEventLogHandler(source, opts)` | A `slog.Handler` writing to the Windows event log. |
| `ValidateName/Exe/Args/Privileges/SDDL` | The validators, exported and fuzzed. |

Off Windows the management calls and `NewEventLogHandler` return
`ErrUnsupported`, `IsService` returns false and `Run` works in console mode; the
validators work everywhere. Errors are sentinels
(`ErrNotInstalled`, `ErrExists`, `ErrNotRunning`, `ErrAccessDenied`,
`ErrTimeout`, `ErrInvalid`) usable with `errors.Is`.

### Config defaults

- Account: the virtual account `NT SERVICE\<Name>`. `LocalSystem` only by
  naming it explicitly.
- Recovery: restart after 5 s, restart after 30 s, then nothing; reset period
  24 h. For a handler that returns an error or panics, the restart waits for
  the next system start on a freshly installed service (see the flag under
  "Specifically unverified" above). `Recovery{CrashOnly: true}` opts out of
  restarts on a non-crash failure: `Install` then leaves
  SERVICE_FAILURE_ACTIONS_FLAG unset, so the actions run only when the process
  dies without reporting SERVICE_STOPPED. A handler error or a recovered panic
  then never restarts the service. It is refused with `ErrInvalid` together
  with `Disabled` or without a restart action.
- DACL: `D:P(A;;GA;;;BA)(A;;GA;;;SY)` (Administrators and SYSTEM full control,
  nobody else). An SDDL that would lock out both is refused. No option lets a
  non-administrator reconfigure, stop, delete or take over the service: an
  Allow ACE giving any other SID
  SERVICE_CHANGE_CONFIG, SERVICE_STOP, DELETE, WRITE_DAC or WRITE_OWNER
  (directly, by hex mask, or through GA/GW/GX/FA/FW/FX, which contain them) is
  refused, because such a right is a path to LocalSystem or removes the service.
  Read rights stay allowed, and start rights are the caller's decision (for
  example `(A;;RP;;;AU)` lets any authenticated user start the service and is
  accepted). SERVICE_START, SERVICE_PAUSE_CONTINUE and
  SERVICE_USER_DEFINED_CONTROL are not refused when spelled directly (they are
  refused through GX/FX, which also carry STOP). Administrators and SYSTEM are
  counted together: the rights they hold, after generic mapping and possibly
  across several effective (not inherit-only) Allow ACEs, must add up to at
  least WRITE_DAC, DELETE, SERVICE_CHANGE_CONFIG,
  SERVICE_STOP and SERVICE_QUERY_STATUS. SYSTEM alone is enough, and then an
  elevated administrator's `Uninstall` (which asks for DELETE) is denied: that
  is the caller's explicit choice. A Deny ACE placed before all of them are
  granted is refused (a safe, conservative rule).
- Stop semantics: after a requested stop the SCM is always told exit code 0
  (so recovery never restarts a service the operator stopped) and `Run` still
  returns the handler's error, except `nil` or a bare `context.Canceled`. An
  error or panic with no stop requested is reported as service-specific exit
  code 1. Call `ready` promptly: no wait hint or checkpoint is sent, and Stop
  fails before `ready`.
- `Install` over an existing event source of the same name ADOPTS it when its
  registry values, as read, are the ones `Install` writes (`CustomSource` 1,
  `EventMessageFile` `%SystemRoot%\System32\EventCreate.exe`, `TypesSupported`
  7, no other value, no subkey): `sc.exe delete`, or an `Uninstall` that failed
  halfway, leaves such a source behind. Any difference makes `Install` fail,
  naming it, with the source untouched. Only values are compared, not the
  key's security descriptor. A rollback removes the source only if this
  `Install` created it. `Uninstall` of a service that is already gone fails
  with `ErrNotInstalled` and does not delete the source (it cannot be proven
  to be ours; the next `Install` adopts it). `Uninstall` of an installed
  service DOES remove an adopted source, by name, like one `Install` created:
  the values cannot tell them apart, and they are the same ones any program
  using x/sys `eventlog.InstallAsEventCreate` writes, so do not give two
  products one source name.
- `Uninstall` and `Stop` on a service already in STOP_PENDING wait for STOPPED
  (within their timeout) instead of failing: per Microsoft's ControlService
  page the SCM refuses the stop control there with
  ERROR_SERVICE_CANNOT_ACCEPT_CTRL (1061). Other states answer differently:
  ERROR_SERVICE_NOT_ACTIVE (1062) when stopped, and
  ERROR_INVALID_SERVICE_CONTROL (1052) when the service does not currently
  accept stop, START_PENDING included. 1061 is mapped to an internal error that
  triggers the wait; 1062 is mapped to `ErrNotRunning`, which `Stop` returns and
  `Uninstall` tolerates; 1052 is returned as the raw errno. On timeout they
  return `ErrTimeout` naming the state, after one last status query (a stop
  call that blocked past the deadline is not a timeout if the service has
  stopped), and never delete the service.
- A recovered handler panic is returned by `Run` with its stack (`svc: handler
  panicked: <value>` and the goroutine trace). The SCM sees a stop, not a
  crash: exit code 1, or 0 after a requested stop. The recovery actions run
  for it only with the non-crash flag, which `CrashOnly` leaves unset. If the
  caller logs `Run`'s error through `EventLogHandler`, the stack goes to the
  Application event log, with the build machine's source paths unless built
  with `-trimpath`, and argument words.
- `DefaultSDDL` is the exported DACL `Install` applies when `Config.SDDL` is
  empty (the SCM's own default is different: it also lets Power Users start and
  stop).
- `Exe` and `Args` containing `%` are refused (the SCM may expand environment
  variables; inferred, not verified); `Exe` is at most 1024 bytes and 1024
  characters and has no alternate-data-stream colon.
- Optional: `RequiredPrivileges`, restricted service SID, `DelayedAutoStart`.

### Validation

Name charset and length, absolute executable path, argument count and size
(no NUL), privilege names against the 36 `Se*Privilege` constants (exact,
duplicates refused), SDDL structure. Limits are this package's conservative
bounds, not documented Windows limits. Invalid input is refused, never
corrected.

## Deviations from the brief

- The result type is `ServiceStatus`, because `Status` is the function name.
- No arbitrary user accounts: they need a password; only the virtual account
  and the three built-in ones.
- Recovery actions are restart or none (no reboot, no run-command).

## Migrating claimward-helper

| claimward-helper | svc |
|---|---|
| `IsWindowsService` | `IsService` |
| Ctrl+C mode | `Run` |
| exit code 1 on start failure | handler returned error |
| install: auto start, LocalSystem, restart 5 s / 30 s / none, reset 24 h | `Config{Account: svc.AccountLocalSystem}` with default recovery (restart of an erroring handler may wait for a reboot, see above) |
| uninstall: stop, poll 300 ms up to 20 s, tolerate not-active, delete | `Uninstall(name, 20*time.Second)` |
| log rotation past 10 MB | out of scope; stays in the application |

## Development

```
go vet ./...
go test -race -cover ./...
GOOS=windows go vet ./...
```

Fuzz targets: `FuzzValidateName`, `FuzzValidateExe`, `FuzzValidateSDDL`,
`FuzzValidatePrivileges`, `FuzzValidateArgs` (corpus in `testdata/fuzz`).

## License

BSD-3-Clause.
