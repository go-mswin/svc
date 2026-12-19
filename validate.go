// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Limits. They are this package's own conservative bounds, not the
// documented limits of Windows: a value above them is refused.
const (
	maxName        = 80
	maxDisplayName = 256
	maxDescription = 1024
	maxExe         = 1024
	maxArgs        = 64
	maxArgsBytes   = 8000
	maxSDDL        = 4096
	maxActions     = 8
	maxDelay       = 24 * time.Hour
	maxReset       = 365 * 24 * time.Hour
	defaultReset   = 24 * time.Hour
)

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// ValidateName refuses a service name that is empty, longer than 80 bytes, or
// holds anything but ASCII letters, digits, '.', '_' and '-'.
func ValidateName(name string) error {
	if name == "" || len(name) > maxName {
		return invalidf("service name must be 1 to %d bytes", maxName)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return invalidf("service name %q: byte %d is not a letter, digit, '.', '_' or '-'", name, i)
		}
	}
	return nil
}

// validateText refuses invalid UTF-8, control characters and long text.
func validateText(what, s string, max int) error {
	if !utf8.ValidString(s) {
		return invalidf("%s is not valid UTF-8", what)
	}
	if utf8.RuneCountInString(s) > max {
		return invalidf("%s is longer than %d characters", what, max)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return invalidf("%s holds a control character", what)
		}
	}
	return nil
}

// ValidateExe refuses anything but an absolute local path "X:\dir\file.exe":
// no UNC or device prefix, no "." or ".." segment, no empty segment, none of
// the characters " < > | * ? %, no ':' after the drive letter, no control
// character, and at most 1024 bytes (and 1024 characters).
func ValidateExe(p string) error {
	if len(p) > maxExe {
		return invalidf("executable path is longer than %d bytes", maxExe)
	}
	if err := validateText("executable path", p, maxExe); err != nil {
		return err
	}
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' ||
		!(p[0] >= 'a' && p[0] <= 'z' || p[0] >= 'A' && p[0] <= 'Z') {
		return invalidf("executable path %q is not an absolute path of the form X:\\dir\\file.exe", p)
	}
	// '%' may be expanded by the SCM (inferred from ImagePath normally being
	// REG_EXPAND_SZ, not verified); ':' after the drive would name an NTFS stream.
	if strings.ContainsAny(p, "\"<>|*?/%") || strings.Contains(p[2:], ":") {
		return invalidf("executable path %q holds a forbidden character", p)
	}
	for _, seg := range strings.Split(p[3:], "\\") {
		if seg == "" || seg == "." || seg == ".." || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return invalidf("executable path %q holds an empty, relative or ill-formed segment", p)
		}
	}
	if !strings.HasSuffix(strings.ToLower(p), ".exe") {
		return invalidf("executable path %q does not end in .exe", p)
	}
	return nil
}

// ValidateArgs refuses more than 64 arguments, 8000 bytes in all, or any
// control character (NUL included), or a '%' (the SCM may expand it: inferred,
// not verified).
func ValidateArgs(args []string) error {
	if len(args) > maxArgs {
		return invalidf("more than %d arguments", maxArgs)
	}
	total := 0
	for i, a := range args {
		total += len(a)
		if strings.Contains(a, "%") {
			return invalidf("argument %d holds '%%', which the SCM may expand", i)
		}
		if err := validateText(fmt.Sprintf("argument %d", i), a, maxArgsBytes); err != nil {
			return err
		}
	}
	if total > maxArgsBytes {
		return invalidf("arguments are longer than %d bytes", maxArgsBytes)
	}
	return nil
}

// knownPrivileges are the privilege constants of winnt.h as listed by
// Microsoft Learn ("Privilege Constants").
var knownPrivileges = map[string]bool{}

func init() {
	for _, p := range strings.Fields(`SeAssignPrimaryTokenPrivilege SeAuditPrivilege SeBackupPrivilege
SeChangeNotifyPrivilege SeCreateGlobalPrivilege SeCreatePagefilePrivilege
SeCreatePermanentPrivilege SeCreateSymbolicLinkPrivilege SeCreateTokenPrivilege
SeDebugPrivilege SeDelegateSessionUserImpersonatePrivilege SeEnableDelegationPrivilege
SeImpersonatePrivilege SeIncreaseBasePriorityPrivilege SeIncreaseQuotaPrivilege
SeIncreaseWorkingSetPrivilege SeLoadDriverPrivilege SeLockMemoryPrivilege
SeMachineAccountPrivilege SeManageVolumePrivilege SeProfileSingleProcessPrivilege
SeRelabelPrivilege SeRemoteShutdownPrivilege SeRestorePrivilege SeSecurityPrivilege
SeShutdownPrivilege SeSyncAgentPrivilege SeSystemEnvironmentPrivilege
SeSystemProfilePrivilege SeSystemtimePrivilege SeTakeOwnershipPrivilege SeTcbPrivilege
SeTimeZonePrivilege SeTrustedCredManAccessPrivilege SeUndockPrivilege
SeUnsolicitedInputPrivilege`) {
		knownPrivileges[p] = true
	}
}

// ValidatePrivileges refuses a name that is not a known privilege constant,
// and duplicates. The match is exact: privilege names are case-sensitive here.
func ValidatePrivileges(names []string) error {
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if !knownPrivileges[n] {
			return invalidf("unknown privilege %q", n)
		}
		if seen[n] {
			return invalidf("privilege %q is listed twice", n)
		}
		seen[n] = true
	}
	return nil
}

// multiString encodes names as the REG_MULTI_SZ-like block expected by
// pmszRequiredPrivileges: S1\0S2\0\0.
func multiString(names []string) []uint16 {
	var out []uint16
	for _, n := range names {
		for _, r := range n {
			out = append(out, uint16(r)) // names are validated ASCII
		}
		out = append(out, 0)
	}
	return append(out, 0)
}

var (
	sddlAliases = strings.Fields(`AN AO AU BA BG BO BU CA CG CO CY DA DC DD DG DU EA ED HI IU LA
LG LS LU LW ME MP MU NO NS NU OW PA PO PS PU RC RD RE RO RS RU SA SI SO SU SY UD WD WR`)
	sddlACEFlg = strings.Fields(`CI OI NP IO ID`)
	// adminSIDs: Administrators and SYSTEM, by alias and by well-known SID.
	adminSIDs = []string{"BA", "SY", "S-1-5-32-544", "S-1-5-18"}
)

// Access-mask bits that let a principal reconfigure, stop or delete a service,
// or rewrite its security: SERVICE_CHANGE_CONFIG, SERVICE_STOP, DELETE,
// WRITE_DAC and WRITE_OWNER. A service that runs as LocalSystem is a path to LocalSystem for
// whoever holds any of them, so only Administrators and SYSTEM may.
const (
	serviceChangeConfig = 0x00000002
	serviceStop         = 0x00000020
	deleteRight         = 0x00010000
	writeDAC            = 0x00040000
	writeOwner          = 0x00080000

	genericAll     = 0x10000000
	genericExecute = 0x20000000
	genericWrite   = 0x40000000

	// privilegedRights also holds the generic and file-generic rights whose
	// mapping contains one of the five bits; refusing them is conservative.
	privilegedRights = serviceChangeConfig | serviceStop | deleteRight | writeDAC | writeOwner |
		genericAll | genericExecute | genericWrite
)

// rightMasks maps the SDDL right codes to their access masks. For a service
// object CC..CR are the SERVICE_* specific rights (DC is CHANGE_CONFIG, WP is
// STOP); FA, FR, FW and FX are the file-generic masks.
var rightMasks = map[string]uint32{
	"GA": genericAll, "GR": 0x80000000, "GW": genericWrite, "GX": genericExecute,
	"RC": 0x00020000, "SD": 0x00010000, "WD": writeDAC, "WO": writeOwner,
	"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20,
	"DT": 0x40, "LO": 0x80, "CR": 0x100,
	"FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0,
}

func inList(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// eatCodes consumes s as a concatenation of two-letter codes of list.
func eatCodes(s string, list []string) bool {
	for s != "" {
		if len(s) < 2 || !inList(list, s[:2]) {
			return false
		}
		s = s[2:]
	}
	return true
}

// hasFlag reports whether the two-letter flags string (already validated by
// eatCodes) holds flag; a substring search would match "CIOI" for "IO".
func hasFlag(flags, flag string) bool {
	for ; len(flags) >= 2; flags = flags[2:] {
		if flags[:2] == flag {
			return true
		}
	}
	return false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validSID(s string) bool {
	if inList(sddlAliases, s) {
		return true
	}
	rest, ok := strings.CutPrefix(s, "S-1-")
	if !ok {
		return false
	}
	for _, part := range strings.Split(rest, "-") {
		if !isDigits(part) || len(part) > 10 {
			return false
		}
	}
	return true
}

// rightsMask parses an SDDL rights field, "0x" hex or two-letter codes.
func rightsMask(s string) (uint32, bool) {
	if hex, ok := strings.CutPrefix(s, "0x"); ok {
		v, err := strconv.ParseUint(hex, 16, 32)
		return uint32(v), err == nil && len(hex) <= 8
	}
	if s == "" {
		return 0, false
	}
	var m uint32
	for ; s != ""; s = s[2:] {
		if len(s) < 2 {
			return 0, false
		}
		v, ok := rightMasks[s[:2]]
		if !ok {
			return 0, false
		}
		m |= v
	}
	return m, true
}

// ValidateSDDL checks a service-object DACL in SDDL. Only a "D:" component is
// accepted (no owner, group or SACL), with the flags P, AR and AI and
// access-allowed or access-denied ACEs of six fields without object GUIDs. It
// also refuses a DACL whose effective Allow ACEs (not inherit-only) for
// Administrators (BA) and SYSTEM (SY) do not add up, after generic mapping, to
// at least WRITE_DAC, DELETE, SERVICE_CHANGE_CONFIG, SERVICE_STOP and
// SERVICE_QUERY_STATUS, or that puts a Deny ACE before all of them are granted, which
// could lock every administrator out, and any Allow ACE that grants
// SERVICE_CHANGE_CONFIG, SERVICE_STOP, DELETE, WRITE_DAC or WRITE_OWNER (directly or
// through a generic right) to another SID: no option lets a non-administrator
// reconfigure, stop, delete or take over the service. Start, pause and
// user-defined control rights spelled directly are not refused: they are the
// caller's decision. On Windows, Install additionally
// parses the string with ConvertStringSecurityDescriptorToSecurityDescriptor.
func ValidateSDDL(s string) error {
	if len(s) > maxSDDL {
		return invalidf("SDDL is longer than %d bytes", maxSDDL)
	}
	rest, ok := strings.CutPrefix(s, "D:")
	if !ok {
		return invalidf("SDDL must be a lone DACL starting with \"D:\"")
	}
	open := strings.IndexByte(rest, '(')
	if open < 0 {
		return invalidf("SDDL has no ACE")
	}
	flags := rest[:open]
	for flags != "" {
		switch {
		case flags[0] == 'P':
			flags = flags[1:]
		case strings.HasPrefix(flags, "AR"), strings.HasPrefix(flags, "AI"):
			flags = flags[2:]
		default:
			return invalidf("SDDL DACL flags %q are not P, AR or AI", rest[:open])
		}
	}
	aces := rest[open:]
	if !strings.HasSuffix(aces, ")") {
		return invalidf("SDDL ACE list is not parenthesised")
	}
	var granted uint32 // rights the administrators' effective Allow ACEs add up to
	for _, ace := range strings.Split(aces[1:len(aces)-1], ")(") {
		g, err := validateACE(ace)
		if err != nil {
			return err
		}
		if g != 0 {
			granted |= g
		} else if granted&adminMustKeep != adminMustKeep && strings.HasPrefix(ace, "D;") {
			// A Deny ACE evaluated before the administrators' Allow ACEs
			// have granted every right they must keep may match them (for
			// instance Everyone) and lock them out.
			return invalidf("SDDL ACE %q: a Deny ACE must follow the Allow ACE of Administrators or SYSTEM", ace)
		}
	}
	if granted&adminMustKeep != adminMustKeep {
		return invalidf("SDDL must allow Administrators (BA) or SYSTEM (SY), together, at least " +
			"WRITE_DAC, DELETE, SERVICE_CHANGE_CONFIG, SERVICE_STOP and SERVICE_QUERY_STATUS")
	}
	return nil
}

// validateACE checks "type;flags;rights;;;sid" and returns the rights it grants
// to administrators (generic rights mapped), zero when it is not an
// Allow ACE for BA or SY.
func validateACE(ace string) (uint32, error) {
	f := strings.Split(ace, ";")
	if len(f) != 6 || f[3] != "" || f[4] != "" {
		return 0, invalidf("SDDL ACE %q is not type;flags;rights;;;sid", ace)
	}
	if f[0] != "A" && f[0] != "D" {
		return 0, invalidf("SDDL ACE %q: type must be A or D", ace)
	}
	if !eatCodes(f[1], sddlACEFlg) {
		return 0, invalidf("SDDL ACE %q: unknown ACE flags", ace)
	}
	mask, ok := rightsMask(f[2])
	if !ok {
		return 0, invalidf("SDDL ACE %q: unknown rights", ace)
	}
	if !validSID(f[5]) {
		return 0, invalidf("SDDL ACE %q: unknown SID", ace)
	}
	isAdmin := inList(adminSIDs, f[5])
	if f[0] == "A" && !isAdmin && mask&privilegedRights != 0 {
		return 0, invalidf("SDDL ACE %q: only Administrators and SYSTEM may be granted "+
			"SERVICE_CHANGE_CONFIG, SERVICE_STOP, DELETE, WRITE_DAC or WRITE_OWNER (or a generic right containing them)", ace)
	}
	// An effective grant: an Allow ACE of an administrator that is not
	// inherit-only. Its rights are returned with the generic ones mapped.
	if f[0] == "A" && isAdmin && !hasFlag(f[1], "IO") {
		return mapGeneric(mask), nil
	}
	return 0, nil
}

// Service-specific rights and the generic mapping, from Microsoft's "Service
// Security and Access Rights".
const (
	serviceQueryConfig  = 0x0001
	serviceQueryStatus  = 0x0004
	serviceEnumDeps     = 0x0008
	serviceStart        = 0x0010
	servicePauseCont    = 0x0040
	serviceInterrogate  = 0x0080
	serviceUserDefined  = 0x0100
	readControl         = 0x00020000
	serviceAllAccess    = 0x000F01FF
	genericRead         = 0x80000000
	adminMustKeep       = writeDAC | deleteRight | serviceChangeConfig | serviceStop | serviceQueryStatus
	genericReadMapped   = readControl | serviceQueryConfig | serviceQueryStatus | serviceInterrogate | serviceEnumDeps
	genericWriteMapped  = readControl | serviceChangeConfig
	genericExecMapped   = readControl | serviceStart | serviceStop | servicePauseCont | serviceUserDefined
	genericBitsToRemove = genericRead | genericWrite | genericExecute | genericAll
)

// mapGeneric replaces the generic bits of mask by the service-specific rights
// they stand for.
func mapGeneric(mask uint32) uint32 {
	out := mask &^ genericBitsToRemove
	if mask&genericAll != 0 {
		out |= serviceAllAccess
	}
	if mask&genericRead != 0 {
		out |= genericReadMapped
	}
	if mask&genericWrite != 0 {
		out |= genericWriteMapped
	}
	if mask&genericExecute != 0 {
		out |= genericExecMapped
	}
	return out
}

// spec is a validated, fully defaulted Config.
type spec struct {
	Name, DisplayName, Description string
	Exe                            string
	Args                           []string
	StartName                      string // "" is LocalSystem
	StartType                      StartType
	DelayedAutoStart               bool
	RestrictedSID                  bool
	Privileges                     []string
	Actions                        []RecoveryAction
	ResetPeriod                    time.Duration
	CrashOnly                      bool
	SDDL                           string
}

var startNames = map[Account]string{
	AccountLocalSystem:    "",
	AccountLocalService:   `NT AUTHORITY\LocalService`,
	AccountNetworkService: `NT AUTHORITY\NetworkService`,
}

func (r Recovery) resolve() ([]RecoveryAction, time.Duration, error) {
	if r.ResetPeriod < 0 || r.ResetPeriod > maxReset {
		return nil, 0, invalidf("recovery reset period must be between 0 and %v", maxReset)
	}
	if r.ResetPeriod != 0 && r.ResetPeriod < time.Second {
		// The SCM takes whole seconds; a shorter period would truncate to 0.
		return nil, 0, invalidf("recovery reset period must be 0 (default) or at least one second")
	}
	reset := r.ResetPeriod
	if reset == 0 {
		reset = defaultReset
	}
	switch {
	case r.Disabled && r.CrashOnly:
		return nil, 0, invalidf("recovery is disabled but CrashOnly is set")
	case r.Disabled && len(r.Actions) > 0:
		return nil, 0, invalidf("recovery is disabled but actions are given")
	case r.Disabled:
		return []RecoveryAction{{Type: ActionNone}}, reset, nil
	case len(r.Actions) == 0:
		return []RecoveryAction{
			{Type: ActionRestart, Delay: 5 * time.Second},
			{Type: ActionRestart, Delay: 30 * time.Second},
			{Type: ActionNone},
		}, reset, nil
	case len(r.Actions) > maxActions:
		return nil, 0, invalidf("more than %d recovery actions", maxActions)
	}
	for i, a := range r.Actions {
		if a.Type != ActionRestart && a.Type != ActionNone {
			return nil, 0, invalidf("recovery action %d: only restart and none are supported", i)
		}
		if a.Delay < 0 || a.Delay > maxDelay {
			return nil, 0, invalidf("recovery action %d: delay must be between 0 and %v", i, maxDelay)
		}
	}
	if r.CrashOnly && !hasRestart(r.Actions) {
		return nil, 0, invalidf("CrashOnly is set but no recovery action restarts the service")
	}
	return append([]RecoveryAction(nil), r.Actions...), reset, nil
}

// resolve validates c and applies the defaults. It refuses; it never repairs.
func (c Config) resolve() (spec, error) {
	s := spec{
		Name: c.Name, DisplayName: c.DisplayName, Description: c.Description,
		Exe: c.Exe, Args: append([]string(nil), c.Args...),
		StartType: c.StartType, DelayedAutoStart: c.DelayedAutoStart,
		RestrictedSID: c.RestrictedSID, Privileges: append([]string(nil), c.RequiredPrivileges...),
		SDDL: c.SDDL,
	}
	if err := ValidateName(c.Name); err != nil {
		return spec{}, err
	}
	if s.DisplayName == "" {
		s.DisplayName = c.Name
	}
	if err := validateText("display name", s.DisplayName, maxDisplayName); err != nil {
		return spec{}, err
	}
	if err := validateText("description", s.Description, maxDescription); err != nil {
		return spec{}, err
	}
	if err := ValidateExe(c.Exe); err != nil {
		return spec{}, err
	}
	if err := ValidateArgs(c.Args); err != nil {
		return spec{}, err
	}
	if c.Account == AccountVirtual {
		s.StartName = `NT SERVICE\` + c.Name
	} else if n, ok := startNames[c.Account]; ok {
		s.StartName = n
	} else {
		return spec{}, invalidf("unknown account %d", int(c.Account))
	}
	if c.StartType < StartAutomatic || c.StartType > StartDisabled {
		return spec{}, invalidf("unknown start type %d", int(c.StartType))
	}
	if c.DelayedAutoStart && c.StartType != StartAutomatic {
		return spec{}, invalidf("delayed auto-start needs the automatic start type")
	}
	if err := ValidatePrivileges(c.RequiredPrivileges); err != nil {
		return spec{}, err
	}
	var err error
	s.CrashOnly = c.Recovery.CrashOnly
	if s.Actions, s.ResetPeriod, err = c.Recovery.resolve(); err != nil {
		return spec{}, err
	}
	if s.SDDL == "" {
		s.SDDL = DefaultSDDL
	}
	if err := ValidateSDDL(s.SDDL); err != nil {
		return spec{}, err
	}
	return s, nil
}
