import { AllowBlockEntry, DetectionRule } from '../types/telemetry';

export const DEFAULT_DETECTION_RULES: DetectionRule[] = [
  {
    id: 'SV-RULE-001',
    name: 'Credential Access Utility or LSASS Inspection Pattern',
    target: 'Process',
    severity: 'Critical',
    mitreTactic: 'Credential Access',
    mitreId: 'T1003.001',
    mitreTechnique: 'OS Credential Dumping: LSASS Memory',
    enabled: true,
    summary:
      'Flags unsigned processes referencing LSASS memory dumping flags or masquerading with lsass helper naming in non-system directories.',
    rationale:
      'Processes outside C:\\Windows\\System32 invoking dump arguments or impersonating LSASS helpers frequently indicate credential harvesting attempts.',
    investigationCommand:
      'Get-CimInstance Win32_Process -Filter "ProcessId = <PID>" | Select-Object Name, ProcessId, ParentProcessId, ExecutablePath, CommandLine',
  },
  {
    id: 'SV-RULE-002',
    name: 'Office Application Spawning Encoded PowerShell',
    target: 'Process',
    severity: 'Medium',
    mitreTactic: 'Execution',
    mitreId: 'T1059.001',
    mitreTechnique: 'Command and Scripting Interpreter: PowerShell',
    enabled: true,
    summary:
      'Detects powershell.exe or pwsh.exe launched by Microsoft Office parents (WINWORD, EXCEL, POWERPNT) with -EncodedCommand or hidden window flags.',
    rationale:
      'Office productivity suites rarely spawn hidden or Base64-encoded PowerShell interpreters during normal document editing workflows.',
    investigationCommand:
      'Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -MaxEvents 20 | Where-Object {$_.Id -eq 4104}',
  },
  {
    id: 'SV-RULE-003',
    name: 'System Binary Masquerading Outside System32',
    target: 'Process',
    severity: 'Critical',
    mitreTactic: 'Defense Evasion',
    mitreId: 'T1036.005',
    mitreTechnique: 'Masquerading: Match Legitimate Name or Location',
    enabled: true,
    summary:
      'Flags core Windows system process names (svchost.exe, csrss.exe, lsass.exe, services.exe, smss.exe) running outside C:\\Windows\\System32 or SysWOW64.',
    rationale:
      'Legitimate Windows service host and subsystem binaries only execute from protected Windows system directories and carry Microsoft Authenticode signatures.',
    investigationCommand:
      'Get-AuthenticodeSignature "<PATH>" | Format-List Status, SignerCertificate, Path; Get-FileHash "<PATH>" -Algorithm SHA256',
  },
  {
    id: 'SV-RULE-004',
    name: 'Signed Proxy Binary Executing User-Temp Payload',
    target: 'Process',
    severity: 'High',
    mitreTactic: 'Defense Evasion',
    mitreId: 'T1218.011',
    mitreTechnique: 'System Binary Proxy Execution: Rundll32',
    enabled: true,
    summary:
      'Detects living-off-the-land proxy binaries (rundll32.exe, regsvr32.exe, mshta.exe) loading DLLs or scripts from AppData\\Local\\Temp or Users\\Public.',
    rationale:
      'Attackers abuse trusted signed Windows utilities to proxy execution of unsigned DLLs staged in user-writable temporary folders.',
    investigationCommand:
      'Get-Process -Id <PID> -Module | Select-Object ModuleName, FileName, FileVersion',
  },
  {
    id: 'SV-RULE-005',
    name: 'Unsigned Executable Running from Public or Temp Directory',
    target: 'Process',
    severity: 'High',
    mitreTactic: 'Execution',
    mitreId: 'T1204.002',
    mitreTechnique: 'User Execution: Malicious File',
    enabled: true,
    summary:
      'Flags unsigned non-system binaries executing directly out of C:\\Users\\Public or temporary staging directories with active network sockets.',
    rationale:
      'Production software is installed under Program Files or signed user directories; unsigned executables with outbound sockets in Public/Temp warrant verification.',
    investigationCommand:
      'Get-NetTCPConnection -OwningProcess <PID> | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State',
  },
  {
    id: 'SV-RULE-006',
    name: 'High-Integrity Shell Spawned by Browser or Mail Client',
    target: 'Process',
    severity: 'High',
    mitreTactic: 'Execution',
    mitreId: 'T1059.003',
    mitreTechnique: 'Command and Scripting Interpreter: Windows Command Shell',
    enabled: true,
    summary:
      'Detects cmd.exe or wscript.exe spawned directly by web browsers (msedge.exe, chrome.exe) or mail clients.',
    rationale:
      'Browser processes are sandboxed and should not launch interactive command interpreters directly.',
    investigationCommand:
      'Get-CimInstance Win32_Process -Filter "ProcessId = <PID>" | Format-List *',
  },
  {
    id: 'SV-RULE-007',
    name: 'LocalSystem Service Executable in User-Writable Path',
    target: 'Service',
    severity: 'High',
    mitreTactic: 'Privilege Escalation',
    mitreId: 'T1574.010',
    mitreTechnique: 'Hijack Execution Flow: Services File Permissions Weakness',
    enabled: true,
    summary:
      'Identifies privileged Windows services running as LocalSystem whose executable resides inside user-writable paths such as AppData or Users.',
    rationale:
      'A standard user can replace or tamper with a binary inside AppData, leading to immediate SYSTEM-level privilege escalation on service restart.',
    investigationCommand:
      'Get-Acl "<PATH>" | Select-Object Path, Owner, AccessToString; sc.exe qc <SERVICE>',
  },
  {
    id: 'SV-RULE-008',
    name: 'Unquoted Privileged Service Binary Path with Spaces',
    target: 'Service',
    severity: 'Medium',
    mitreTactic: 'Privilege Escalation',
    mitreId: 'T1574.009',
    mitreTechnique: 'Hijack Execution Flow: Path Interception by Unquoted Path',
    enabled: true,
    summary:
      'Detects auto-start services whose binary path contains whitespace without enclosing quotation marks.',
    rationale:
      'Windows CreateProcess parses unquoted paths sequentially, allowing a planted binary along an earlier path segment to execute with service privileges.',
    investigationCommand:
      'Get-CimInstance Win32_Service -Filter "Name=\'<SERVICE>\'" | Select-Object Name, StartMode, StartName, PathName',
  },
  {
    id: 'SV-RULE-009',
    name: 'Unsigned Auto-Start Service in Non-Standard Location',
    target: 'Service',
    severity: 'Medium',
    mitreTactic: 'Persistence',
    mitreId: 'T1543.003',
    mitreTechnique: 'Create or Modify System Process: Windows Service',
    enabled: true,
    summary:
      'Flags Auto-Start services lacking a valid Authenticode signature whose binary resides outside System32 and Program Files.',
    rationale:
      'Persistence mechanisms frequently register unsigned binaries in ProgramData or custom folders as auto-start Windows services.',
    investigationCommand:
      'Get-Service -Name "<SERVICE>" | Format-List *; Get-AuthenticodeSignature "<PATH>"',
  },
  {
    id: 'SV-RULE-010',
    name: 'Service Running Under Interactive Domain User Account',
    target: 'Service',
    severity: 'Low',
    mitreTactic: 'Persistence',
    mitreId: 'T1078.002',
    mitreTechnique: 'Valid Accounts: Domain Accounts',
    enabled: true,
    summary:
      'Surfaces Windows services configured to authenticate with a standard domain user account rather than a managed service account.',
    rationale:
      'Interactive domain accounts used on services expose cached credentials and complicate password rotation audits.',
    investigationCommand:
      'sc.exe qc <SERVICE>',
  },
];

export const DEFAULT_ALLOW_BLOCK_LIST: AllowBlockEntry[] = [
  {
    id: 'ab-001',
    listType: 'Allowlist',
    indicatorType: 'Signer',
    value: 'Microsoft Windows Publisher',
    reason: 'Core operating system binaries signed by Microsoft root certificate',
    addedBy: 'SOC Baseline Policy',
    addedAt: '2026-11-14 09:00:00',
  },
  {
    id: 'ab-002',
    listType: 'Allowlist',
    indicatorType: 'Path',
    value: 'C:\\Program Files\\Windows Defender\\MsMpEng.exe',
    reason: 'Approved enterprise endpoint security engine',
    addedBy: 'm.chen',
    addedAt: '2026-11-20 14:22:10',
  },
  {
    id: 'ab-003',
    listType: 'Allowlist',
    indicatorType: 'Signer',
    value: 'SentinelView Internal IT Signing CA',
    reason: 'Verified internal IT automation utilities',
    addedBy: 'secops-admin',
    addedAt: '2026-12-01 11:05:00',
  },
  {
    id: 'ab-004',
    listType: 'Blocklist',
    indicatorType: 'Path',
    value: 'C:\\Users\\Public\\svchost.exe',
    reason: 'Known masquerading location for unauthorized service host clones',
    addedBy: 'SOC Threat Intel',
    addedAt: '2026-12-05 16:40:00',
  },
  {
    id: 'ab-005',
    listType: 'Blocklist',
    indicatorType: 'SHA-256 Hash',
    value: '9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0',
    reason: 'Flagged unsigned credential memory dumper hash from incident IR-2026-118',
    addedBy: 'secops-admin',
    addedAt: '2026-12-09 08:15:30',
  },
];

export interface MitreMatrixColumn {
  tactic: string;
  tacticId: string;
  techniques: {
    id: string;
    name: string;
    ruleIds: string[];
  }[];
}

export const MITRE_ATTACK_MATRIX: MitreMatrixColumn[] = [
  {
    tactic: 'Execution',
    tacticId: 'TA0002',
    techniques: [
      { id: 'T1059.001', name: 'PowerShell', ruleIds: ['SV-RULE-002'] },
      { id: 'T1059.003', name: 'Windows Command Shell', ruleIds: ['SV-RULE-006'] },
      { id: 'T1204.002', name: 'User Execution: Malicious File', ruleIds: ['SV-RULE-005'] },
    ],
  },
  {
    tactic: 'Persistence',
    tacticId: 'TA0003',
    techniques: [
      { id: 'T1543.003', name: 'Windows Service', ruleIds: ['SV-RULE-009'] },
      { id: 'T1078.002', name: 'Domain Accounts', ruleIds: ['SV-RULE-010'] },
    ],
  },
  {
    tactic: 'Privilege Escalation',
    tacticId: 'TA0004',
    techniques: [
      { id: 'T1574.010', name: 'Services File Permissions Weakness', ruleIds: ['SV-RULE-007'] },
      { id: 'T1574.009', name: 'Unquoted Service Path', ruleIds: ['SV-RULE-008'] },
    ],
  },
  {
    tactic: 'Defense Evasion',
    tacticId: 'TA0005',
    techniques: [
      { id: 'T1036.005', name: 'Match Legitimate Name or Location', ruleIds: ['SV-RULE-003'] },
      { id: 'T1218.011', name: 'System Binary Proxy Execution: Rundll32', ruleIds: ['SV-RULE-004'] },
    ],
  },
  {
    tactic: 'Credential Access',
    tacticId: 'TA0006',
    techniques: [
      { id: 'T1003.001', name: 'LSASS Memory', ruleIds: ['SV-RULE-001'] },
    ],
  },
];
