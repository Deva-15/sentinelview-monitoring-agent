import {
  AlertFinding,
  AlertOverride,
  AllowBlockEntry,
  DetectionRule,
  EvaluatedTelemetry,
  ProcessRecord,
  ScanSnapshot,
  ServiceRecord,
  Severity,
} from '../types/telemetry';

const SYSTEM_PROTECTED_NAMES = new Set([
  'svchost.exe',
  'csrss.exe',
  'lsass.exe',
  'services.exe',
  'smss.exe',
  'wininit.exe',
  'winlogon.exe',
]);

const OFFICE_PARENTS = new Set(['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe']);
const BROWSER_PARENTS = new Set(['msedge.exe', 'chrome.exe', 'firefox.exe', 'outlook.exe']);

const SEVERITY_ORDER: Record<Severity, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Informational: 4,
};

function matchesEntry(
  entry: AllowBlockEntry,
  target: { name?: string; path?: string; sha256?: string; signer?: string }
): boolean {
  const val = entry.value.trim().toLowerCase();
  if (!val) return false;
  switch (entry.indicatorType) {
    case 'Path':
      return Boolean(target.path && target.path.toLowerCase().includes(val));
    case 'SHA-256 Hash':
      return Boolean(target.sha256 && target.sha256.toLowerCase() === val);
    case 'Signer':
      return Boolean(target.signer && target.signer.toLowerCase().includes(val));
    case 'Process Name':
      return Boolean(target.name && target.name.toLowerCase() === val);
    default:
      return false;
  }
}

export function evaluateScanTelemetry(
  scan: ScanSnapshot,
  rules: DetectionRule[],
  allowBlockList: AllowBlockEntry[],
  alertOverrides: Record<string, AlertOverride>
): EvaluatedTelemetry {
  const rulesById = new Map<string, DetectionRule>();
  rules.forEach((r) => rulesById.set(r.id, r));

  const procByPid = new Map<number, ProcessRecord>();
  scan.processes.forEach((p) => procByPid.set(p.pid, p));

  const allowEntries = allowBlockList.filter((e) => e.listType === 'Allowlist');
  const blockEntries = allowBlockList.filter((e) => e.listType === 'Blocklist');

  const isAllowlisted = (target: { name?: string; path?: string; sha256?: string; signer?: string }) =>
    allowEntries.some((entry) => matchesEntry(entry, target));

  const findings: AlertFinding[] = [];
  const suspiciousPids = new Set<number>();
  const flaggedServiceNames = new Set<string>();
  const ruleMatchCounts: Record<string, number> = {};
  rules.forEach((r) => {
    ruleMatchCounts[r.id] = 0;
  });

  const pushFinding = (
    rule: DetectionRule,
    idKey: string,
    targetType: 'Process' | 'Service',
    targetLabel: string,
    evidence: string,
    extra: {
      targetPid?: number;
      targetServiceName?: string;
      path?: string;
      sha256?: string;
      signer?: string;
    }
  ) => {
    const override = alertOverrides[idKey];
    const status = override?.status ?? 'Open';
    ruleMatchCounts[rule.id] = (ruleMatchCounts[rule.id] ?? 0) + 1;
    findings.push({
      id: idKey,
      ruleId: rule.id,
      ruleName: rule.name,
      targetType,
      targetLabel,
      targetPid: extra.targetPid,
      targetServiceName: extra.targetServiceName,
      evidence,
      rationale: rule.rationale,
      severity: rule.severity,
      status,
      mitreTactic: rule.mitreTactic,
      mitreId: rule.mitreId,
      mitreTechnique: rule.mitreTechnique,
      detectedAt: scan.timestamp,
      investigationCommand: rule.investigationCommand
        .replace(/<PID>/g, String(extra.targetPid ?? ''))
        .replace(/<PATH>/g, extra.path ?? '')
        .replace(/<SERVICE>/g, extra.targetServiceName ?? ''),
      analystNote: override?.analystNote,
      path: extra.path,
      sha256: extra.sha256,
      signer: extra.signer,
    });
  };

  // Evaluate Process Rules
  for (const proc of scan.processes) {
    const lowerName = proc.name.toLowerCase();
    const lowerPath = proc.path.toLowerCase();
    const lowerCmd = proc.commandLine.toLowerCase();
    const parent = procByPid.get(proc.ppid);
    const parentName = parent ? parent.name.toLowerCase() : '';

    // Allowlist check (only suppress if specifically allowlisted by exact Path, Hash, or Process Name — not broad OS Signer)
    const explicitlyAllowed = allowEntries
      .filter((e) => e.indicatorType !== 'Signer')
      .some((e) => matchesEntry(e, proc));

    if (explicitlyAllowed) continue;

    // SV-RULE-003: System binary masquerading outside System32 / SysWOW64
    const r003 = rulesById.get('SV-RULE-003');
    if (
      r003?.enabled &&
      SYSTEM_PROTECTED_NAMES.has(lowerName) &&
      lowerPath.length > 0 &&
      !lowerPath.includes('\\windows\\system32\\') &&
      !lowerPath.includes('\\windows\\syswow64\\')
    ) {
      suspiciousPids.add(proc.pid);
      pushFinding(
        r003,
        `SV-RULE-003::proc::${proc.pid}`,
        'Process',
        `${proc.name} (PID ${proc.pid})`,
        `System binary name running from ${proc.path}`,
        { targetPid: proc.pid, path: proc.path, sha256: proc.sha256, signer: proc.signer }
      );
      continue;
    }

    // SV-RULE-001: Credential access utility / LSASS dump pattern
    const r001 = rulesById.get('SV-RULE-001');
    if (
      r001?.enabled &&
      proc.signatureStatus !== 'Valid' &&
      (lowerName.includes('lsass') || lowerCmd.includes('-dump') || lowerCmd.includes('sekurlsa'))
    ) {
      suspiciousPids.add(proc.pid);
      pushFinding(
        r001,
        `SV-RULE-001::proc::${proc.pid}`,
        'Process',
        `${proc.name} (PID ${proc.pid})`,
        `Unsigned binary referencing LSASS memory dump flags from ${proc.path}`,
        { targetPid: proc.pid, path: proc.path, sha256: proc.sha256, signer: proc.signer }
      );
      continue;
    }

    // SV-RULE-002: Office app spawning encoded PowerShell
    const r002 = rulesById.get('SV-RULE-002');
    if (
      r002?.enabled &&
      (lowerName === 'powershell.exe' || lowerName === 'pwsh.exe') &&
      OFFICE_PARENTS.has(parentName) &&
      (lowerCmd.includes('-encodedcommand') || lowerCmd.includes(' -enc ') || lowerCmd.includes('hidden'))
    ) {
      suspiciousPids.add(proc.pid);
      pushFinding(
        r002,
        `SV-RULE-002::proc::${proc.pid}`,
        'Process',
        `${proc.name} (PID ${proc.pid})`,
        `Spawned by ${parent?.name ?? 'Office'} with -EncodedCommand flag`,
        { targetPid: proc.pid, path: proc.path, sha256: proc.sha256, signer: proc.signer }
      );
      continue;
    }

    // SV-RULE-004: Signed proxy binary executing payload from Temp / Public
    const r004 = rulesById.get('SV-RULE-004');
    if (
      r004?.enabled &&
      (lowerName === 'rundll32.exe' || lowerName === 'regsvr32.exe' || lowerName === 'mshta.exe') &&
      (lowerCmd.includes('\\appdata\\local\\temp\\') || lowerCmd.includes('\\users\\public\\'))
    ) {
      suspiciousPids.add(proc.pid);
      pushFinding(
        r004,
        `SV-RULE-004::proc::${proc.pid}`,
        'Process',
        `${proc.name} (PID ${proc.pid})`,
        `Proxy execution loading unsigned DLL payload from user Temp directory`,
        { targetPid: proc.pid, path: proc.path, sha256: proc.sha256, signer: proc.signer }
      );
      continue;
    }

    // SV-RULE-006: Browser spawning command shell
    const r006 = rulesById.get('SV-RULE-006');
    if (
      r006?.enabled &&
      (lowerName === 'cmd.exe' || lowerName === 'wscript.exe') &&
      BROWSER_PARENTS.has(parentName)
    ) {
      suspiciousPids.add(proc.pid);
      pushFinding(
        r006,
        `SV-RULE-006::proc::${proc.pid}`,
        'Process',
        `${proc.name} (PID ${proc.pid})`,
        `Command shell spawned directly by browser process ${parent?.name ?? 'browser'}`,
        { targetPid: proc.pid, path: proc.path, sha256: proc.sha256, signer: proc.signer }
      );
      continue;
    }

    // SV-RULE-005: Unsigned binary in Public/Temp with active network connections
    const r005 = rulesById.get('SV-RULE-005');
    if (
      r005?.enabled &&
      proc.signatureStatus !== 'Valid' &&
      (lowerPath.includes('\\users\\public\\') || lowerPath.includes('\\temp\\')) &&
      (proc.networkConnections ?? 0) > 0
    ) {
      suspiciousPids.add(proc.pid);
      pushFinding(
        r005,
        `SV-RULE-005::proc::${proc.pid}`,
        'Process',
        `${proc.name} (PID ${proc.pid})`,
        `Unsigned executable in user-writable folder with ${proc.networkConnections} active socket(s)`,
        { targetPid: proc.pid, path: proc.path, sha256: proc.sha256, signer: proc.signer }
      );
      continue;
    }

    // Check custom user blocklist match if not already flagged
    const customBlocked = blockEntries.find((e) => matchesEntry(e, proc));
    if (customBlocked) {
      suspiciousPids.add(proc.pid);
      const idKey = `BLOCKLIST::proc::${proc.pid}`;
      const override = alertOverrides[idKey];
      findings.push({
        id: idKey,
        ruleId: 'SV-BLOCKLIST',
        ruleName: 'Custom Blocklist Indicator Match',
        targetType: 'Process',
        targetLabel: `${proc.name} (PID ${proc.pid})`,
        targetPid: proc.pid,
        evidence: `Matched blocklist ${customBlocked.indicatorType}: ${customBlocked.value}`,
        rationale: customBlocked.reason,
        severity: 'Critical',
        status: override?.status ?? 'Open',
        mitreTactic: 'Execution',
        mitreId: 'T1204.002',
        mitreTechnique: 'User Execution: Malicious File',
        detectedAt: scan.timestamp,
        investigationCommand: `Get-CimInstance Win32_Process -Filter "ProcessId = ${proc.pid}"`,
        analystNote: override?.analystNote,
        path: proc.path,
        sha256: proc.sha256,
        signer: proc.signer,
      });
    }
  }

  // Evaluate Service Rules
  for (const svc of scan.services) {
    const lowerPath = svc.binaryPath.toLowerCase();
    const svcTarget = { name: svc.name, path: svc.binaryPath, signer: svc.signer };
    if (isAllowlisted({ path: svc.binaryPath, name: svc.name })) continue;

    // SV-RULE-007: LocalSystem service in user-writable AppData path
    const r007 = rulesById.get('SV-RULE-007');
    if (
      r007?.enabled &&
      svc.account.toLowerCase().includes('localsystem') &&
      (svc.pathWritableByUsers || lowerPath.includes('\\appdata\\') || lowerPath.includes('\\users\\'))
    ) {
      flaggedServiceNames.add(svc.name);
      pushFinding(
        r007,
        `SV-RULE-007::svc::${svc.name}`,
        'Service',
        svc.name,
        `LocalSystem service executable in user-writable AppData path`,
        { targetServiceName: svc.name, path: svc.binaryPath, signer: svc.signer }
      );
      continue;
    }

    // SV-RULE-008: Unquoted service path with spaces
    const r008 = rulesById.get('SV-RULE-008');
    if (r008?.enabled && svc.unquotedPath) {
      flaggedServiceNames.add(svc.name);
      pushFinding(
        r008,
        `SV-RULE-008::svc::${svc.name}`,
        'Service',
        svc.name,
        `Unquoted privileged service binary path containing spaces (${svc.binaryPath})`,
        { targetServiceName: svc.name, path: svc.binaryPath, signer: svc.signer }
      );
      continue;
    }

    // SV-RULE-009: Unsigned Auto-Start service in non-standard path
    const r009 = rulesById.get('SV-RULE-009');
    if (
      r009?.enabled &&
      svc.signatureStatus !== 'Valid' &&
      (svc.startMode === 'Auto' || svc.startMode === 'Auto (Delayed)') &&
      !lowerPath.includes('\\windows\\system32\\') &&
      !lowerPath.includes('\\program files')
    ) {
      flaggedServiceNames.add(svc.name);
      pushFinding(
        r009,
        `SV-RULE-009::svc::${svc.name}`,
        'Service',
        svc.name,
        `Unsigned auto-start service binary located in ${svc.binaryPath}`,
        { targetServiceName: svc.name, path: svc.binaryPath, signer: svc.signer }
      );
      continue;
    }

    // SV-RULE-010: Interactive domain account on service
    const r010 = rulesById.get('SV-RULE-010');
    if (
      r010?.enabled &&
      !svc.account.toLowerCase().includes('localsystem') &&
      !svc.account.toLowerCase().includes('localservice') &&
      !svc.account.toLowerCase().includes('networkservice') &&
      svc.account.includes('\\')
    ) {
      flaggedServiceNames.add(svc.name);
      pushFinding(
        r010,
        `SV-RULE-010::svc::${svc.name}`,
        'Service',
        svc.name,
        `Service configured to run under interactive domain account ${svc.account}`,
        { targetServiceName: svc.name, path: svc.binaryPath, signer: svc.signer }
      );
    }

    void svcTarget;
  }

  // Sort findings by severity, then ruleId
  findings.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });

  // Active alerts (Open or Acknowledged)
  const activeAlerts = findings.filter((f) => f.status === 'Open' || f.status === 'Acknowledged');
  const resolvedNow = findings.filter((f) => f.status === 'Resolved' || f.status === 'False Positive').length;

  const severityCounts: Record<Severity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Informational: 0,
  };
  activeAlerts.forEach((f) => {
    severityCounts[f.severity] += 1;
  });

  // Process stats
  let signedExpected = 0;
  let unsignedReview = 0;
  for (const p of scan.processes) {
    if (suspiciousPids.has(p.pid)) continue;
    if (p.signatureStatus === 'Valid') {
      signedExpected += 1;
    } else {
      unsignedReview += 1;
    }
  }

  // Service stats
  let running = 0;
  let stopped = 0;
  let autoStart = 0;
  for (const s of scan.services) {
    if (s.state === 'Running') running += 1;
    else stopped += 1;
    if (s.startMode === 'Auto' || s.startMode === 'Auto (Delayed)') autoStart += 1;
  }

  // Deterministic Health Score (yields 84% on baseline: 100 - (2*4 + 2*2.5 + 3*1) = 84)
  const penalty =
    severityCounts.Critical * 4 +
    severityCounts.High * 2.5 +
    severityCounts.Medium * 1 +
    severityCounts.Low * 0.5;
  const healthScore = Math.max(12, Math.min(100, Math.round(100 - penalty)));

  return {
    alerts: findings,
    openAlertsCount: activeAlerts.length,
    acknowledgedAlertsCount: findings.filter((f) => f.status === 'Acknowledged').length,
    resolvedTotalCount: scan.resolvedHistoricalCount + resolvedNow,
    severityCounts,
    totalActiveFindings: activeAlerts.length,
    processStats: {
      total: scan.processes.length,
      signedExpected,
      unsignedReview,
      suspiciousChain: suspiciousPids.size,
      suspiciousPids,
    },
    serviceStats: {
      total: scan.services.length,
      running,
      stopped,
      autoStart,
      writableFlagged: flaggedServiceNames.size,
      flaggedServiceNames,
    },
    healthScore,
    ruleMatchCounts,
  };
}

export function validateImportedScanJson(rawText: string): ScanSnapshot {
  const parsed = JSON.parse(rawText);
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('JSON root must be an object.');
  }
  if (!parsed.system || !Array.isArray(parsed.processes) || !Array.isArray(parsed.services)) {
    throw new Error('Missing required fields: system, processes, or services.');
  }

  const processes: ProcessRecord[] = parsed.processes.map((p: Partial<ProcessRecord>, idx: number) => ({
    pid: Number(p.pid ?? 1000 + idx),
    ppid: Number(p.ppid ?? 4),
    name: String(p.name ?? 'unknown.exe'),
    path: String(p.path ?? ''),
    commandLine: String(p.commandLine ?? p.name ?? ''),
    username: String(p.username ?? parsed.system.username ?? 'UNKNOWN'),
    sessionId: Number(p.sessionId ?? 1),
    signatureStatus:
      p.signatureStatus === 'Valid' || p.signatureStatus === 'Invalid' ? p.signatureStatus : 'Unsigned',
    signer: String(p.signer ?? (p.signatureStatus === 'Valid' ? 'Verified Signer' : 'Unsigned / Unknown')),
    sha256: String(p.sha256 ?? ''),
    cpuPercent: Number(p.cpuPercent ?? 0),
    memoryMb: Number(p.memoryMb ?? 0),
    startTime: String(p.startTime ?? parsed.timestamp ?? ''),
    integrityLevel:
      p.integrityLevel === 'System' || p.integrityLevel === 'High' || p.integrityLevel === 'Low'
        ? p.integrityLevel
        : 'Medium',
    networkConnections: Number(p.networkConnections ?? 0),
  }));

  const services: ServiceRecord[] = parsed.services.map((s: Partial<ServiceRecord>, idx: number) => ({
    name: String(s.name ?? `Service_${idx}`),
    displayName: String(s.displayName ?? s.name ?? `Service ${idx}`),
    state: s.state === 'Running' || s.state === 'Paused' ? s.state : 'Stopped',
    startMode:
      s.startMode === 'Auto' || s.startMode === 'Auto (Delayed)' || s.startMode === 'Disabled'
        ? s.startMode
        : 'Manual',
    account: String(s.account ?? 'LocalSystem'),
    binaryPath: String(s.binaryPath ?? ''),
    description: String(s.description ?? ''),
    signatureStatus:
      s.signatureStatus === 'Valid' || s.signatureStatus === 'Invalid' ? s.signatureStatus : 'Unsigned',
    signer: String(s.signer ?? 'Unsigned / Unknown'),
    pathWritableByUsers: Boolean(s.pathWritableByUsers),
    unquotedPath: Boolean(s.unquotedPath),
    pid: s.pid ? Number(s.pid) : null,
  }));

  const nowTs = String(parsed.timestamp ?? new Date().toISOString().replace('T', ' ').slice(0, 19));
  const shortDate = nowTs.length >= 10 ? `${nowTs.slice(5, 7)}/${nowTs.slice(8, 10)}` : 'Now';

  return {
    id: `scan-imported-${Date.now()}`,
    label: `Imported Scan — ${parsed.system.hostname || 'Endpoint'}`,
    shortDate,
    provenance: 'imported',
    timestamp: nowTs,
    relativeScanText: 'Imported just now',
    collectorVersion: String(parsed.collectorVersion ?? 'SV-PS v2.4.1'),
    resolvedHistoricalCount: 0,
    system: {
      hostname: String(parsed.system.hostname ?? 'Unknown'),
      windowsVersion: String(parsed.system.windowsVersion ?? 'Windows'),
      username: String(parsed.system.username ?? 'N/A'),
      architecture: String(parsed.system.architecture ?? 'x64 (AMD64)'),
      domain: parsed.system.domain ? String(parsed.system.domain) : undefined,
    },
    processes,
    services,
  };
}
