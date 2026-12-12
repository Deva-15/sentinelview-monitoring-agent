import { AlertOverride, ProcessRecord, ScanSnapshot, ServiceRecord } from '../types/telemetry';

function makeHash(seed: string): string {
  let h1 = 0xdeadbeef ^ seed.length;
  let h2 = 0x41c6ce57 ^ seed.length;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const part = (n: number) => (n >>> 0).toString(16).padStart(8, '0');
  const base = part(h1) + part(h2) + part(h1 ^ 0x5a5a5a5a) + part(h2 ^ 0xa5a5a5a5);
  return (base + base).slice(0, 64);
}

function buildBaselineProcesses(): ProcessRecord[] {
  const core: ProcessRecord[] = [
    {
      pid: 4,
      ppid: 0,
      name: 'System',
      path: 'C:\\Windows\\System32\\ntoskrnl.exe',
      commandLine: 'System',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('ntoskrnl.exe'),
      cpuPercent: 0.4,
      memoryMb: 12,
      startTime: '2026-12-10 08:01:02',
      integrityLevel: 'System',
    },
    {
      pid: 128,
      ppid: 4,
      name: 'Registry',
      path: 'C:\\Windows\\System32\\ntoskrnl.exe',
      commandLine: 'Registry',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('registry'),
      cpuPercent: 0.0,
      memoryMb: 64,
      startTime: '2026-12-10 08:01:03',
      integrityLevel: 'System',
    },
    {
      pid: 412,
      ppid: 4,
      name: 'smss.exe',
      path: 'C:\\Windows\\System32\\smss.exe',
      commandLine: '\\SystemRoot\\System32\\smss.exe',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('smss.exe'),
      cpuPercent: 0.0,
      memoryMb: 4,
      startTime: '2026-12-10 08:01:04',
      integrityLevel: 'System',
    },
    {
      pid: 620,
      ppid: 412,
      name: 'csrss.exe',
      path: 'C:\\Windows\\System32\\csrss.exe',
      commandLine: '%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('csrss.exe'),
      cpuPercent: 0.1,
      memoryMb: 8,
      startTime: '2026-12-10 08:01:05',
      integrityLevel: 'System',
    },
    {
      pid: 716,
      ppid: 412,
      name: 'wininit.exe',
      path: 'C:\\Windows\\System32\\wininit.exe',
      commandLine: 'wininit.exe',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('wininit.exe'),
      cpuPercent: 0.0,
      memoryMb: 7,
      startTime: '2026-12-10 08:01:06',
      integrityLevel: 'System',
    },
    {
      pid: 804,
      ppid: 716,
      name: 'services.exe',
      path: 'C:\\Windows\\System32\\services.exe',
      commandLine: 'C:\\Windows\\system32\\services.exe',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('services.exe'),
      cpuPercent: 0.2,
      memoryMb: 18,
      startTime: '2026-12-10 08:01:07',
      integrityLevel: 'System',
    },
    {
      pid: 840,
      ppid: 716,
      name: 'lsass.exe',
      path: 'C:\\Windows\\System32\\lsass.exe',
      commandLine: 'C:\\Windows\\system32\\lsass.exe',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('lsass.exe'),
      cpuPercent: 0.3,
      memoryMb: 34,
      startTime: '2026-12-10 08:01:07',
      integrityLevel: 'System',
    },
    {
      pid: 944,
      ppid: 804,
      name: 'svchost.exe',
      path: 'C:\\Windows\\System32\\svchost.exe',
      commandLine: 'C:\\Windows\\system32\\svchost.exe -k DcomLaunch -p',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('svchost-real'),
      cpuPercent: 0.3,
      memoryMb: 28,
      startTime: '2026-12-10 08:01:09',
      integrityLevel: 'System',
    },
    {
      pid: 1020,
      ppid: 804,
      name: 'svchost.exe',
      path: 'C:\\Windows\\System32\\svchost.exe',
      commandLine: 'C:\\Windows\\system32\\svchost.exe -k RPCSS -p',
      username: 'NT AUTHORITY\\NETWORK SERVICE',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('svchost-real'),
      cpuPercent: 0.2,
      memoryMb: 21,
      startTime: '2026-12-10 08:01:09',
      integrityLevel: 'System',
    },
    {
      pid: 1240,
      ppid: 804,
      name: 'MsMpEng.exe',
      path: 'C:\\Program Files\\Windows Defender\\MsMpEng.exe',
      commandLine: '"C:\\Program Files\\Windows Defender\\MsMpEng.exe"',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 0,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows Publisher',
      sha256: makeHash('MsMpEng.exe'),
      cpuPercent: 1.8,
      memoryMb: 214,
      startTime: '2026-12-10 08:01:14',
      integrityLevel: 'System',
    },
    {
      pid: 1480,
      ppid: 620,
      name: 'winlogon.exe',
      path: 'C:\\Windows\\System32\\winlogon.exe',
      commandLine: 'winlogon.exe',
      username: 'NT AUTHORITY\\SYSTEM',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('winlogon.exe'),
      cpuPercent: 0.0,
      memoryMb: 14,
      startTime: '2026-12-10 08:01:18',
      integrityLevel: 'System',
    },
    {
      pid: 2210,
      ppid: 1480,
      name: 'dwm.exe',
      path: 'C:\\Windows\\System32\\dwm.exe',
      commandLine: '"dwm.exe"',
      username: 'Window Manager\\DWM-1',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('dwm.exe'),
      cpuPercent: 1.2,
      memoryMb: 92,
      startTime: '2026-12-10 08:01:22',
      integrityLevel: 'High',
    },
    {
      pid: 5408,
      ppid: 1480,
      name: 'explorer.exe',
      path: 'C:\\Windows\\explorer.exe',
      commandLine: 'C:\\Windows\\Explorer.EXE',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('explorer.exe'),
      cpuPercent: 1.4,
      memoryMb: 138,
      startTime: '2026-12-10 08:02:05',
      integrityLevel: 'Medium',
    },
    {
      pid: 6880,
      ppid: 5408,
      name: 'WINWORD.EXE',
      path: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE',
      commandLine: '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" /n "C:\\Users\\m.chen\\Downloads\\Q4_Vendor_Invoice.docm"',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Corporation',
      sha256: makeHash('WINWORD.EXE'),
      cpuPercent: 2.3,
      memoryMb: 186,
      startTime: '2026-12-11 02:54:11',
      integrityLevel: 'Medium',
    },
    {
      pid: 6912,
      ppid: 5408,
      name: 'msedge.exe',
      path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      commandLine: '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --profile-directory=Default',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Corporation',
      sha256: makeHash('msedge.exe'),
      cpuPercent: 3.6,
      memoryMb: 312,
      startTime: '2026-12-10 08:04:12',
      integrityLevel: 'Medium',
      networkConnections: 9,
    },
    {
      pid: 7104,
      ppid: 5408,
      name: 'Teams.exe',
      path: 'C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe',
      commandLine: '"C:\\Program Files\\WindowsApps\\MSTeams\\ms-teams.exe"',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Corporation',
      sha256: makeHash('ms-teams.exe'),
      cpuPercent: 1.9,
      memoryMb: 284,
      startTime: '2026-12-10 08:03:45',
      integrityLevel: 'Medium',
      networkConnections: 4,
    },
    {
      pid: 7340,
      ppid: 5408,
      name: 'Code.exe',
      path: 'C:\\Users\\m.chen\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe',
      commandLine: '"C:\\Users\\m.chen\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Corporation',
      sha256: makeHash('Code.exe'),
      cpuPercent: 2.1,
      memoryMb: 410,
      startTime: '2026-12-10 09:12:00',
      integrityLevel: 'Medium',
    },
    // --- 4 SUSPICIOUS PROCESSES (triggering 4 process findings) ---
    {
      pid: 6144,
      ppid: 5408,
      name: 'svchost.exe',
      path: 'C:\\Users\\Public\\svchost.exe',
      commandLine: 'C:\\Users\\Public\\svchost.exe -k netsvcs -silent',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Unsigned',
      signer: 'Unsigned / Unknown',
      sha256: '4a7b2c9d1e0f8a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b',
      cpuPercent: 4.8,
      memoryMb: 46,
      startTime: '2026-12-11 02:57:04',
      integrityLevel: 'Medium',
      networkConnections: 2,
    },
    {
      pid: 8412,
      ppid: 6144,
      name: 'lsass_helper.exe',
      path: 'C:\\ProgramData\\Temp\\lsass_helper.exe',
      commandLine: 'C:\\ProgramData\\Temp\\lsass_helper.exe -target lsass.exe -dump C:\\ProgramData\\Temp\\mem.dmp',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Unsigned',
      signer: 'Unsigned / Unknown',
      sha256: '9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0',
      cpuPercent: 6.1,
      memoryMb: 52,
      startTime: '2026-12-11 03:02:19',
      integrityLevel: 'High',
      networkConnections: 0,
    },
    {
      pid: 7920,
      ppid: 6880,
      name: 'powershell.exe',
      path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      commandLine:
        'powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAFMAeQBzAHQAZQBtAC4ATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAA=',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('powershell.exe'),
      cpuPercent: 1.5,
      memoryMb: 68,
      startTime: '2026-12-11 02:55:21',
      integrityLevel: 'Medium',
      networkConnections: 1,
    },
    {
      pid: 8104,
      ppid: 7920,
      name: 'rundll32.exe',
      path: 'C:\\Windows\\System32\\rundll32.exe',
      commandLine:
        'C:\\Windows\\System32\\rundll32.exe C:\\Users\\m.chen\\AppData\\Local\\Temp\\upd_sync.dll,DllRegisterServer',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('rundll32.exe'),
      cpuPercent: 0.9,
      memoryMb: 24,
      startTime: '2026-12-11 02:56:03',
      integrityLevel: 'Medium',
      networkConnections: 1,
    },
  ];

  // Add 12 unsigned / review benign processes (no threat rules triggered)
  const unsignedTemplates: Array<{ name: string; path: string; cmd: string; ppid: number; mem: number }> = [
    { name: 'dev-proxy-local.exe', path: 'C:\\DevTools\\proxy\\dev-proxy-local.exe', cmd: 'dev-proxy-local.exe --port 8080', ppid: 7340, mem: 38 },
    { name: 'usb-dock-tray.exe', path: 'C:\\Program Files\\DockUtil\\usb-dock-tray.exe', cmd: '"C:\\Program Files\\DockUtil\\usb-dock-tray.exe" --minimized', ppid: 5408, mem: 19 },
    { name: 'csv-validator.exe', path: 'C:\\DevTools\\bin\\csv-validator.exe', cmd: 'csv-validator.exe --watch', ppid: 7340, mem: 26 },
    { name: 'local-redis.exe', path: 'C:\\DevTools\\redis\\local-redis.exe', cmd: 'local-redis.exe redis.conf', ppid: 7340, mem: 44 },
    { name: 'log-tailer.exe', path: 'C:\\Tools\\LogViewer\\log-tailer.exe', cmd: 'log-tailer.exe --tail 100', ppid: 5408, mem: 16 },
    { name: 'print-bridge.exe', path: 'C:\\Program Files\\OfficePrint\\print-bridge.exe', cmd: 'print-bridge.exe /tray', ppid: 5408, mem: 22 },
    { name: 'badge-reader.exe', path: 'C:\\Program Files\\CorpBadge\\badge-reader.exe', cmd: 'badge-reader.exe -daemon', ppid: 804, mem: 15 },
    { name: 'kbd-macro.exe', path: 'C:\\Tools\\KbdHelper\\kbd-macro.exe', cmd: 'kbd-macro.exe --profile work', ppid: 5408, mem: 12 },
    { name: 'sqlite-browser.exe', path: 'C:\\DevTools\\SQLite\\sqlite-browser.exe', cmd: 'sqlite-browser.exe', ppid: 5408, mem: 54 },
    { name: 'mock-smtp.exe', path: 'C:\\DevTools\\MailCatch\\mock-smtp.exe', cmd: 'mock-smtp.exe --port 1025', ppid: 7340, mem: 31 },
    { name: 'schema-lint.exe', path: 'C:\\DevTools\\bin\\schema-lint.exe', cmd: 'schema-lint.exe --daemon', ppid: 7340, mem: 29 },
    { name: 'font-sync.exe', path: 'C:\\Program Files\\DesignSync\\font-sync.exe', cmd: 'font-sync.exe --silent', ppid: 5408, mem: 18 },
  ];

  unsignedTemplates.forEach((tpl, idx) => {
    core.push({
      pid: 9000 + idx * 12,
      ppid: tpl.ppid,
      name: tpl.name,
      path: tpl.path,
      commandLine: tpl.cmd,
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Unsigned',
      signer: 'Unsigned / Internal Tool',
      sha256: makeHash(tpl.name + idx),
      cpuPercent: Number((0.1 + (idx % 4) * 0.2).toFixed(1)),
      memoryMb: tpl.mem,
      startTime: `2026-12-10 09:${String(15 + idx).padStart(2, '0')}:10`,
      integrityLevel: 'Medium',
    });
  });

  // Fill remaining Signed / Expected processes so total is exactly 148
  // Currently: 17 signed core + 4 suspicious + 12 unsigned = 33. Need 115 more signed processes (17 + 115 = 132 signed/expected).
  const signedGroups: Array<{ name: string; path: string; cmd: string; signer: string; ppid: number; user: string; level: 'System' | 'Medium' | 'High' }> = [
    { name: 'svchost.exe', path: 'C:\\Windows\\System32\\svchost.exe', cmd: 'C:\\Windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p', signer: 'Microsoft Windows', ppid: 804, user: 'NT AUTHORITY\\SYSTEM', level: 'System' },
    { name: 'svchost.exe', path: 'C:\\Windows\\System32\\svchost.exe', cmd: 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p', signer: 'Microsoft Windows', ppid: 804, user: 'NT AUTHORITY\\LOCAL SERVICE', level: 'System' },
    { name: 'svchost.exe', path: 'C:\\Windows\\System32\\svchost.exe', cmd: 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p', signer: 'Microsoft Windows', ppid: 804, user: 'NT AUTHORITY\\SYSTEM', level: 'System' },
    { name: 'svchost.exe', path: 'C:\\Windows\\System32\\svchost.exe', cmd: 'C:\\Windows\\system32\\svchost.exe -k NetworkService -p', signer: 'Microsoft Windows', ppid: 804, user: 'NT AUTHORITY\\NETWORK SERVICE', level: 'System' },
    { name: 'RuntimeBroker.exe', path: 'C:\\Windows\\System32\\RuntimeBroker.exe', cmd: 'C:\\Windows\\System32\\RuntimeBroker.exe -Embedding', signer: 'Microsoft Windows', ppid: 944, user: 'CORP\\m.chen', level: 'Medium' },
    { name: 'msedge.exe', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', cmd: '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --type=renderer', signer: 'Microsoft Corporation', ppid: 6912, user: 'CORP\\m.chen', level: 'Medium' },
    { name: 'Code.exe', path: 'C:\\Users\\m.chen\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', cmd: '"C:\\Users\\m.chen\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe" --type=utility', signer: 'Microsoft Corporation', ppid: 7340, user: 'CORP\\m.chen', level: 'Medium' },
    { name: 'conhost.exe', path: 'C:\\Windows\\System32\\conhost.exe', cmd: '\\??\\C:\\Windows\\system32\\conhost.exe 0x4', signer: 'Microsoft Windows', ppid: 804, user: 'NT AUTHORITY\\SYSTEM', level: 'System' },
    { name: 'dllhost.exe', path: 'C:\\Windows\\System32\\dllhost.exe', cmd: 'C:\\Windows\\system32\\DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}', signer: 'Microsoft Windows', ppid: 944, user: 'CORP\\m.chen', level: 'Medium' },
    { name: 'SearchHost.exe', path: 'C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS\\SearchHost.exe', cmd: '"C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS\\SearchHost.exe"', signer: 'Microsoft Windows', ppid: 5408, user: 'CORP\\m.chen', level: 'Medium' },
    { name: 'SecurityHealthSystray.exe', path: 'C:\\Windows\\System32\\SecurityHealthSystray.exe', cmd: '"C:\\Windows\\System32\\SecurityHealthSystray.exe"', signer: 'Microsoft Windows', ppid: 5408, user: 'CORP\\m.chen', level: 'Medium' },
    { name: 'OneDrive.exe', path: 'C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe', cmd: '"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background', signer: 'Microsoft Corporation', ppid: 5408, user: 'CORP\\m.chen', level: 'Medium' },
    { name: 'WmiPrvSE.exe', path: 'C:\\Windows\\System32\\wbem\\WmiPrvSE.exe', cmd: 'C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding', signer: 'Microsoft Windows', ppid: 944, user: 'NT AUTHORITY\\NETWORK SERVICE', level: 'System' },
    { name: 'spoolsv.exe', path: 'C:\\Windows\\System32\\spoolsv.exe', cmd: 'C:\\Windows\\System32\\spoolsv.exe', signer: 'Microsoft Windows', ppid: 804, user: 'NT AUTHORITY\\SYSTEM', level: 'System' },
    { name: 'taskhostw.exe', path: 'C:\\Windows\\System32\\taskhostw.exe', cmd: 'taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}', signer: 'Microsoft Windows', ppid: 944, user: 'CORP\\m.chen', level: 'Medium' },
  ];

  for (let i = 0; i < 115; i++) {
    const g = signedGroups[i % signedGroups.length];
    const pid = 1600 + i * 28;
    core.push({
      pid,
      ppid: g.ppid,
      name: g.name,
      path: g.path,
      commandLine: g.cmd,
      username: g.user,
      sessionId: g.user.includes('SYSTEM') || g.user.includes('SERVICE') ? 0 : 1,
      signatureStatus: 'Valid',
      signer: g.signer,
      sha256: makeHash(`${g.name}-${i}`),
      cpuPercent: Number(((i % 7) * 0.1).toFixed(1)),
      memoryMb: 14 + ((i * 11) % 85),
      startTime: '2026-12-10 08:01:30',
      integrityLevel: g.level,
    });
  }

  return core;
}

function buildBaselineServices(): ServiceRecord[] {
  // Exact totals: 94 services -> 68 Running, 26 Stopped, 52 Auto-Start, 3 Writable / Flagged
  const services: ServiceRecord[] = [
    // --- 3 FLAGGED SERVICES (all Running + Auto-Start) ---
    {
      name: 'CorpTelemetrySvc',
      displayName: 'Corporate Telemetry Sync Service',
      state: 'Running',
      startMode: 'Auto',
      account: 'LocalSystem',
      binaryPath: 'C:\\Users\\m.chen\\AppData\\Local\\CorpTelemetry\\telemetry_svc.exe',
      description: 'Collects workstation diagnostics and forwards metrics to local relay.',
      signatureStatus: 'Unsigned',
      signer: 'Unsigned / Unknown',
      pathWritableByUsers: true,
      unquotedPath: false,
      pid: 6410,
    },
    {
      name: 'LegacyPrintHelper',
      displayName: 'Legacy Print Spooler Helper',
      state: 'Running',
      startMode: 'Auto',
      account: 'LocalSystem',
      binaryPath: 'C:\\Program Files\\Legacy Print Tools\\spool helper.exe',
      description: 'Bridges legacy departmental multifunction printers with Windows print queue.',
      signatureStatus: 'Valid',
      signer: 'Legacy Print Systems Inc.',
      pathWritableByUsers: false,
      unquotedPath: true,
      pid: 5112,
    },
    {
      name: 'RemoteDiagAgent',
      displayName: 'Remote Diagnostics Maintenance Agent',
      state: 'Running',
      startMode: 'Auto (Delayed)',
      account: 'LocalSystem',
      binaryPath: 'C:\\ProgramData\\DiagAgent\\diag_agent.exe',
      description: 'Background agent used for hardware health probes and diagnostic bundles.',
      signatureStatus: 'Unsigned',
      signer: 'Unsigned / Unknown',
      pathWritableByUsers: false,
      unquotedPath: false,
      pid: 5890,
    },
  ];

  // Remaining 91 services needed:
  // Running needed: 68 - 3 = 65
  // Stopped needed: 26
  // Auto-Start needed: 52 - 3 = 49 (let's make 49 Running+Auto, 16 Running+Manual, 26 Stopped+Manual/Disabled)
  // Check: Running = 3 + 49 + 16 = 68; Stopped = 26; Total = 94; Auto-Start = 3 + 49 = 52! Exact match!

  const knownRunningAuto: Array<[string, string, string, string]> = [
    ['WinDefend', 'Microsoft Defender Antivirus Service', 'LocalSystem', '"C:\\Program Files\\Windows Defender\\MsMpEng.exe"'],
    ['EventLog', 'Windows Event Log', 'NT AUTHORITY\\LocalService', 'C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted -p'],
    ['Dnscache', 'DNS Client', 'NT AUTHORITY\\NetworkService', 'C:\\Windows\\System32\\svchost.exe -k NetworkService -p'],
    ['Dhcp', 'DHCP Client', 'NT AUTHORITY\\LocalService', 'C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted -p'],
    ['LanmanWorkstation', 'Workstation', 'NT AUTHORITY\\NetworkService', 'C:\\Windows\\System32\\svchost.exe -k NetworkService -p'],
    ['LanmanServer', 'Server', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p'],
    ['RpcSs', 'Remote Procedure Call (RPC)', 'NT AUTHORITY\\NetworkService', 'C:\\Windows\\System32\\svchost.exe -k rpcss -p'],
    ['DcomLaunch', 'DCOM Server Process Launcher', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k DcomLaunch -p'],
    ['BFE', 'Base Filtering Engine', 'NT AUTHORITY\\LocalService', 'C:\\Windows\\System32\\svchost.exe -k LocalServiceNoNetworkFirewall -p'],
    ['MpsSvc', 'Windows Defender Firewall', 'NT AUTHORITY\\LocalService', 'C:\\Windows\\System32\\svchost.exe -k LocalServiceNoNetworkFirewall -p'],
    ['Spooler', 'Print Spooler', 'LocalSystem', 'C:\\Windows\\System32\\spoolsv.exe'],
    ['Schedule', 'Task Scheduler', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p'],
    ['CryptSvc', 'Cryptographic Services', 'NT AUTHORITY\\NetworkService', 'C:\\Windows\\System32\\svchost.exe -k NetworkService -p'],
    ['Winmgmt', 'Windows Management Instrumentation', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p'],
    ['W32Time', 'Windows Time', 'NT AUTHORITY\\LocalService', 'C:\\Windows\\System32\\svchost.exe -k LocalService'],
    ['Power', 'Power Management Service', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k DcomLaunch -p'],
    ['PlugPlay', 'Plug and Play', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k DcomLaunch -p'],
    ['ProfSvc', 'User Profile Service', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p'],
    ['SamSs', 'Security Accounts Manager', 'LocalSystem', 'C:\\Windows\\System32\\lsass.exe'],
    ['LSM', 'Local Session Manager', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k DcomLaunch -p'],
    ['SecurityHealthService', 'Windows Security Service', 'LocalSystem', 'C:\\Windows\\System32\\SecurityHealthService.exe'],
    ['SysMain', 'SysMain Optimization', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k LocalSystemNetworkRestricted -p'],
    ['Themes', 'Windows Themes', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p'],
    ['UserManager', 'User Manager', 'LocalSystem', 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p'],
    ['WSearch', 'Windows Search', 'LocalSystem', 'C:\\Windows\\System32\\SearchIndexer.exe /Embedding'],
  ];

  for (let i = 0; i < 49; i++) {
    const base = knownRunningAuto[i % knownRunningAuto.length];
    const suffix = i >= knownRunningAuto.length ? `_${i - knownRunningAuto.length + 1}` : '';
    services.push({
      name: `${base[0]}${suffix}`,
      displayName: suffix ? `${base[1]} (Module ${i - knownRunningAuto.length + 1})` : base[1],
      state: 'Running',
      startMode: i % 5 === 0 ? 'Auto (Delayed)' : 'Auto',
      account: base[2],
      binaryPath: base[3],
      description: `Standard signed Windows operating system service (${base[1]}).`,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      pathWritableByUsers: false,
      unquotedPath: false,
      pid: 944 + (i % 10) * 16,
    });
  }

  const manualRunningTemplates = [
    ['BITS', 'Background Intelligent Transfer Service'],
    ['wuauserv', 'Windows Update'],
    ['TrustedInstaller', 'Windows Modules Installer'],
    ['VaultSvc', 'Credential Manager'],
    ['NlaSvc', 'Network Location Awareness'],
    ['netprofm', 'Network List Service'],
    ['WinHttpAutoProxySvc', 'WinHTTP Web Proxy Auto-Discovery'],
    ['Appinfo', 'Application Information'],
    ['ClipSVC', 'Client License Service'],
    ['StateRepository', 'State Repository Service'],
    ['TimeBrokerSvc', 'Time Broker'],
    ['TokenBroker', 'Web Account Manager'],
    ['UsoSvc', 'Update Orchestrator Service'],
    ['Wcmsvc', 'Windows Connection Manager'],
    ['WlanSvc', 'WLAN AutoConfig'],
    ['DiagTrack', 'Connected User Experiences and Telemetry'],
  ];

  manualRunningTemplates.forEach(([svcName, disp], idx) => {
    services.push({
      name: svcName,
      displayName: disp,
      state: 'Running',
      startMode: 'Manual',
      account: idx % 2 === 0 ? 'LocalSystem' : 'NT AUTHORITY\\LocalService',
      binaryPath: 'C:\\Windows\\System32\\svchost.exe -k netsvcs -p',
      description: `On-demand Windows service (${disp}).`,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      pathWritableByUsers: false,
      unquotedPath: false,
      pid: 1400 + idx * 14,
    });
  });

  const stoppedTemplates = [
    ['RemoteRegistry', 'Remote Registry', 'Disabled'],
    ['Telnet', 'Telnet Client Service', 'Disabled'],
    ['Fax', 'Windows Fax Service', 'Manual'],
    ['WerSvc', 'Windows Error Reporting Service', 'Manual'],
    ['vss', 'Volume Shadow Copy', 'Manual'],
    ['swprv', 'Microsoft Software Shadow Copy Provider', 'Manual'],
    ['ALG', 'Application Layer Gateway Service', 'Manual'],
    ['AppMgmt', 'Application Management', 'Manual'],
    ['AxInstSV', 'ActiveX Installer', 'Manual'],
    ['bthserv', 'Bluetooth Support Service', 'Manual'],
    ['CertPropSvc', 'Certificate Propagation', 'Manual'],
    ['COMSysApp', 'COM+ System Application', 'Manual'],
    ['defragsvc', 'Optimize Drives', 'Manual'],
    ['dot3svc', 'Wired AutoConfig', 'Manual'],
    ['EFS', 'Encrypting File System', 'Manual'],
    ['fdPHost', 'Function Discovery Provider Host', 'Manual'],
    ['hidserv', 'Human Interface Device Service', 'Manual'],
    ['IKEEXT', 'IKE and AuthIP IPsec Keying Modules', 'Manual'],
    ['lltdsvc', 'Link-Layer Topology Discovery Mapper', 'Manual'],
    ['msiserver', 'Windows Installer', 'Manual'],
    ['Netman', 'Network Connections', 'Manual'],
    ['PcaSvc', 'Program Compatibility Assistant', 'Manual'],
    ['QWAVE', 'Quality Windows Audio Video Experience', 'Manual'],
    ['SCardSvr', 'Smart Card', 'Disabled'],
    ['SDRSVC', 'Windows Backup', 'Manual'],
    ['WpcMonSvc', 'Parental Controls', 'Disabled'],
  ] as const;

  stoppedTemplates.forEach(([svcName, disp, mode]) => {
    services.push({
      name: svcName,
      displayName: disp,
      state: 'Stopped',
      startMode: mode,
      account: 'LocalSystem',
      binaryPath: 'C:\\Windows\\System32\\svchost.exe -k LocalService',
      description: `Inactive Windows component service (${disp}).`,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      pathWritableByUsers: false,
      unquotedPath: false,
      pid: null,
    });
  });

  return services;
}

export const DEMO_BASELINE_SCAN: ScanSnapshot = {
  id: 'scan-2026-12-11',
  label: 'Demo Baseline — WS-CORP-042',
  shortDate: '12/11',
  provenance: 'demo',
  timestamp: '2026-12-11 03:18:42',
  relativeScanText: 'Last scan 26m ago',
  collectorVersion: 'SV-PS v2.4.1',
  resolvedHistoricalCount: 12,
  historicalTrendCount: 7,
  system: {
    hostname: 'WS-CORP-042',
    windowsVersion: 'Win 11 Ent 23H2',
    username: 'CORP\\m.chen',
    architecture: 'x64 (AMD64)',
    domain: 'CORP.LOCAL',
    uptimeHours: 19.3,
  },
  processes: buildBaselineProcesses(),
  services: buildBaselineServices(),
};

export const DEFAULT_ALERT_OVERRIDES: Record<string, AlertOverride> = {
  'SV-RULE-002::proc::7920': {
    status: 'Acknowledged',
    analystNote: 'Under review with user m.chen — verifying macro origin in Q4_Vendor_Invoice.docm.',
  },
};

function makeHistoricalSnapshot(
  id: string,
  shortDate: string,
  timestamp: string,
  trendCount: number,
  keepRuleTargets: {
    includeFakeSvchost: boolean;
    includeLsassHelper: boolean;
    includeRundll: boolean;
    includePowershell: boolean;
    includeExtraBrowserCmd: boolean;
    includeCorpTelemetry: boolean;
    includeLegacyPrint: boolean;
    includeRemoteDiag: boolean;
  }
): ScanSnapshot {
  const procs = buildBaselineProcesses().filter((p) => {
    if (p.pid === 6144 && !keepRuleTargets.includeFakeSvchost) return false;
    if (p.pid === 8412 && !keepRuleTargets.includeLsassHelper) return false;
    if (p.pid === 8104 && !keepRuleTargets.includeRundll) return false;
    if (p.pid === 7920 && !keepRuleTargets.includePowershell) return false;
    return true;
  });

  if (keepRuleTargets.includeExtraBrowserCmd) {
    procs.push({
      pid: 8824,
      ppid: 6912,
      name: 'cmd.exe',
      path: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: 'cmd.exe /c whoami /all && ipconfig /all',
      username: 'CORP\\m.chen',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('cmd.exe'),
      cpuPercent: 0.4,
      memoryMb: 12,
      startTime: timestamp,
      integrityLevel: 'High',
    });
  }

  const svcs = buildBaselineServices().filter((s) => {
    if (s.name === 'CorpTelemetrySvc' && !keepRuleTargets.includeCorpTelemetry) return false;
    if (s.name === 'LegacyPrintHelper' && !keepRuleTargets.includeLegacyPrint) return false;
    if (s.name === 'RemoteDiagAgent' && !keepRuleTargets.includeRemoteDiag) return false;
    return true;
  });

  return {
    id,
    label: `Historical Snapshot — ${shortDate}`,
    shortDate,
    provenance: 'demo',
    timestamp,
    relativeScanText: `Captured ${shortDate}`,
    collectorVersion: 'SV-PS v2.4.1',
    resolvedHistoricalCount: 9,
    historicalTrendCount: trendCount,
    system: { ...DEMO_BASELINE_SCAN.system },
    processes: procs,
    services: svcs,
  };
}

export const INITIAL_SCAN_HISTORY: ScanSnapshot[] = [
  makeHistoricalSnapshot('scan-2026-12-07', '12/07', '2026-12-07 09:14:12', 3, {
    includeFakeSvchost: false,
    includeLsassHelper: false,
    includeRundll: false,
    includePowershell: false,
    includeExtraBrowserCmd: false,
    includeCorpTelemetry: true,
    includeLegacyPrint: true,
    includeRemoteDiag: true,
  }),
  makeHistoricalSnapshot('scan-2026-12-08', '12/08', '2026-12-08 09:22:05', 5, {
    includeFakeSvchost: false,
    includeLsassHelper: false,
    includeRundll: true,
    includePowershell: true,
    includeExtraBrowserCmd: false,
    includeCorpTelemetry: true,
    includeLegacyPrint: true,
    includeRemoteDiag: true,
  }),
  makeHistoricalSnapshot('scan-2026-12-09', '12/09', '2026-12-09 14:05:38', 4, {
    includeFakeSvchost: false,
    includeLsassHelper: false,
    includeRundll: false,
    includePowershell: true,
    includeExtraBrowserCmd: false,
    includeCorpTelemetry: true,
    includeLegacyPrint: true,
    includeRemoteDiag: true,
  }),
  makeHistoricalSnapshot('scan-2026-12-10', '12/10', '2026-12-10 18:44:19', 8, {
    includeFakeSvchost: true,
    includeLsassHelper: true,
    includeRundll: true,
    includePowershell: true,
    includeExtraBrowserCmd: true,
    includeCorpTelemetry: true,
    includeLegacyPrint: true,
    includeRemoteDiag: true,
  }),
  DEMO_BASELINE_SCAN,
];

export function buildSampleElevatedScan(): ScanSnapshot {
  const baseProcs = buildBaselineProcesses();
  baseProcs.push(
    {
      pid: 9412,
      ppid: 6912,
      name: 'cmd.exe',
      path: 'C:\\Windows\\System32\\cmd.exe',
      commandLine: 'cmd.exe /c nltest /domain_trusts && net group "Domain Admins" /domain',
      username: 'CORP\\r.patel',
      sessionId: 1,
      signatureStatus: 'Valid',
      signer: 'Microsoft Windows',
      sha256: makeHash('cmd-elevated'),
      cpuPercent: 0.7,
      memoryMb: 14,
      startTime: '2026-12-11 08:31:15',
      integrityLevel: 'High',
      networkConnections: 0,
    },
    {
      pid: 9455,
      ppid: 9412,
      name: 'beacon_sync.exe',
      path: 'C:\\Users\\Public\\beacon_sync.exe',
      commandLine: 'C:\\Users\\Public\\beacon_sync.exe --endpoint 198.51.100.42:443',
      username: 'CORP\\r.patel',
      sessionId: 1,
      signatureStatus: 'Unsigned',
      signer: 'Unsigned / Unknown',
      sha256: makeHash('beacon_sync.exe'),
      cpuPercent: 3.1,
      memoryMb: 36,
      startTime: '2026-12-11 08:32:04',
      integrityLevel: 'Medium',
      networkConnections: 3,
    }
  );

  const baseSvcs = buildBaselineServices();
  baseSvcs.push({
    name: 'FinanceSyncHelper',
    displayName: 'Finance ERP Sync Agent',
    state: 'Running',
    startMode: 'Auto',
    account: 'CORP\\svc_fin_interactive',
    binaryPath: 'C:\\Program Files\\FinanceERP\\sync.exe',
    description: 'Synchronizes local finance journals with ERP server.',
    signatureStatus: 'Valid',
    signer: 'Enterprise Finance Corp',
    pathWritableByUsers: false,
    unquotedPath: false,
    pid: 9120,
  });

  return {
    id: `scan-imported-${Date.now()}`,
    label: 'Imported Scan — WS-FIN-019',
    shortDate: '12/11*',
    provenance: 'imported',
    timestamp: '2026-12-11 08:40:12',
    relativeScanText: 'Just imported',
    collectorVersion: 'SV-PS v2.4.1',
    resolvedHistoricalCount: 4,
    system: {
      hostname: 'WS-FIN-019',
      windowsVersion: 'Win 11 Pro 24H2',
      username: 'CORP\\r.patel',
      architecture: 'x64 (AMD64)',
      domain: 'CORP.LOCAL',
      uptimeHours: 7.5,
    },
    processes: baseProcs,
    services: baseSvcs,
  };
}

export const COLLECTOR_SCRIPT_PS1 = `<#
.SYNOPSIS
  SentinelView Read-Only Windows Process & Service Collector (v2.4.1)
.DESCRIPTION
  Collects read-only endpoint telemetry (system metadata, running processes,
  parent-child PIDs, command lines, Authenticode signatures, SHA-256 hashes,
  and Windows services) into a local JSON file for SentinelView analysis.
  Performs ZERO modifications, ZERO network transmissions, and ZERO process termination.
#>

param(
    [string]$OutputPath = ".\\SentinelView-Scan-$($env:COMPUTERNAME)-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
)

$ErrorActionPreference = 'SilentlyContinue'

Write-Host "[SentinelView] Starting read-only endpoint collection..." -ForegroundColor Cyan

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem

$systemMeta = [ordered]@{
    hostname       = $env:COMPUTERNAME
    windowsVersion = "$($os.Caption) ($($os.Version))"
    username       = "$($env:USERDOMAIN)\\$($env:USERNAME)"
    architecture   = $os.OSArchitecture
    domain         = $cs.Domain
}

$processes = Get-CimInstance Win32_Process | ForEach-Object {
    $path = $_.ExecutablePath
    $sigStatus = 'Unsigned'
    $signer = 'Unsigned / Unknown'
    $hash = ''

    if ($path -and (Test-Path $path)) {
        $sig = Get-AuthenticodeSignature -FilePath $path
        if ($sig) {
            $sigStatus = if ($sig.Status -eq 'Valid') { 'Valid' } elseif ($sig.Status -eq 'NotSigned') { 'Unsigned' } else { 'Invalid' }
            if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
        }
        $fileHash = Get-FileHash -Path $path -Algorithm SHA256
        if ($fileHash) { $hash = $fileHash.Hash.ToLower() }
    }

    [ordered]@{
        pid             = [int]$_.ProcessId
        ppid            = [int]$_.ParentProcessId
        name            = $_.Name
        path            = if ($path) { $path } else { '' }
        commandLine     = if ($_.CommandLine) { $_.CommandLine } else { $_.Name }
        username        = $systemMeta.username
        sessionId       = [int]$_.SessionId
        signatureStatus = $sigStatus
        signer          = $signer
        sha256          = $hash
        cpuPercent      = 0.0
        memoryMb        = [math]::Round($_.WorkingSetSize / 1MB, 1)
        startTime       = if ($_.CreationDate) { $_.CreationDate.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
        integrityLevel  = 'Medium'
    }
}

$services = Get-CimInstance Win32_Service | ForEach-Object {
    $rawPath = $_.PathName
    $cleanPath = if ($rawPath) { ($rawPath -replace '^"([^"]+)".*', '$1' -split ' ')[0] } else { '' }
    $sigStatus = 'Unsigned'
    $signer = 'Unsigned / Unknown'
    if ($cleanPath -and (Test-Path $cleanPath)) {
        $sig = Get-AuthenticodeSignature -FilePath $cleanPath
        if ($sig -and $sig.Status -eq 'Valid') {
            $sigStatus = 'Valid'
            $signer = $sig.SignerCertificate.Subject
        }
    }

    $unquoted = $false
    if ($rawPath -and -not $rawPath.StartsWith('"') -and $rawPath -match '\\s' -and $rawPath -match '\\.exe') {
        $exeIdx = $rawPath.ToLower().IndexOf('.exe')
        if ($exeIdx -gt 0 -and $rawPath.Substring(0, $exeIdx).Contains(' ')) {
            $unquoted = $true
        }
    }

    [ordered]@{
        name                = $_.Name
        displayName         = $_.DisplayName
        state               = $_.State
        startMode           = $_.StartMode
        account             = $_.StartName
        binaryPath          = if ($rawPath) { $rawPath } else { '' }
        description         = if ($_.Description) { $_.Description } else { '' }
        signatureStatus     = $sigStatus
        signer              = $signer
        pathWritableByUsers = ($rawPath -match '\\\\Users\\\\|\\\\AppData\\\\|\\\\Temp\\\\')
        unquotedPath        = $unquoted
        pid                 = if ($_.ProcessId -gt 0) { [int]$_.ProcessId } else { $null }
    }
}

$payload = [ordered]@{
    schemaVersion    = '2.4'
    collectorVersion = 'SV-PS v2.4.1'
    timestamp        = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    system           = $systemMeta
    processes        = @($processes)
    services         = @($services)
}

$payload | ConvertTo-Json -Depth 6 | Out-File -FilePath $OutputPath -Encoding UTF8
Write-Host "[SentinelView] Read-only scan saved to $OutputPath" -ForegroundColor Green
`;
