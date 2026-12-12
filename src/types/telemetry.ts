export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';

export type AlertStatus = 'Open' | 'Acknowledged' | 'Resolved' | 'False Positive';

export type SignatureStatus = 'Valid' | 'Unsigned' | 'Invalid';

export type ServiceState = 'Running' | 'Stopped' | 'Paused';

export type ServiceStartMode = 'Auto' | 'Manual' | 'Disabled' | 'Auto (Delayed)';

export type NavRoute =
  | 'home'
  | 'dashboard'
  | 'process-tree'
  | 'process-inventory'
  | 'startup-services'
  | 'security-alerts'
  | 'detection-rules'
  | 'agent-import'
  | 'detection-reports'
  | 'scan-history'
  | 'allowlist-blocklist'
  | 'mitre-attack'
  | 'portal-support';

export type PortalTab =
  | 'chat-support'
  | 'calendar'
  | 'submit-project'
  | 'faqs'
  | 'job-portal';

export interface SystemMetadata {
  hostname: string;
  windowsVersion: string;
  username: string;
  architecture: string;
  domain?: string;
  uptimeHours?: number;
}

export interface ProcessRecord {
  pid: number;
  ppid: number;
  name: string;
  path: string;
  commandLine: string;
  username: string;
  sessionId: number;
  signatureStatus: SignatureStatus;
  signer: string;
  sha256: string;
  cpuPercent: number;
  memoryMb: number;
  startTime: string;
  integrityLevel: 'System' | 'High' | 'Medium' | 'Low';
  networkConnections?: number;
}

export interface ServiceRecord {
  name: string;
  displayName: string;
  state: ServiceState;
  startMode: ServiceStartMode;
  account: string;
  binaryPath: string;
  description: string;
  signatureStatus: SignatureStatus;
  signer: string;
  pathWritableByUsers: boolean;
  unquotedPath: boolean;
  pid: number | null;
}

export interface DetectionRule {
  id: string;
  name: string;
  target: 'Process' | 'Service';
  severity: Severity;
  mitreTactic: string;
  mitreId: string;
  mitreTechnique: string;
  enabled: boolean;
  summary: string;
  rationale: string;
  investigationCommand: string;
}

export interface AlertFinding {
  id: string;
  ruleId: string;
  ruleName: string;
  targetType: 'Process' | 'Service';
  targetLabel: string;
  targetPid?: number;
  targetServiceName?: string;
  evidence: string;
  rationale: string;
  severity: Severity;
  status: AlertStatus;
  mitreTactic: string;
  mitreId: string;
  mitreTechnique: string;
  detectedAt: string;
  investigationCommand: string;
  analystNote?: string;
  path?: string;
  sha256?: string;
  signer?: string;
}

export interface AllowBlockEntry {
  id: string;
  listType: 'Allowlist' | 'Blocklist';
  indicatorType: 'Path' | 'SHA-256 Hash' | 'Signer' | 'Process Name';
  value: string;
  reason: string;
  addedBy: string;
  addedAt: string;
}

export interface ScanSnapshot {
  id: string;
  label: string;
  shortDate: string;
  provenance: 'demo' | 'imported';
  timestamp: string;
  relativeScanText: string;
  collectorVersion: string;
  resolvedHistoricalCount: number;
  system: SystemMetadata;
  processes: ProcessRecord[];
  services: ServiceRecord[];
  historicalTrendCount?: number;
}

export interface AlertOverride {
  status: AlertStatus;
  analystNote?: string;
}

export interface EvaluatedTelemetry {
  alerts: AlertFinding[];
  openAlertsCount: number;
  acknowledgedAlertsCount: number;
  resolvedTotalCount: number;
  severityCounts: Record<Severity, number>;
  totalActiveFindings: number;
  processStats: {
    total: number;
    signedExpected: number;
    unsignedReview: number;
    suspiciousChain: number;
    suspiciousPids: Set<number>;
  };
  serviceStats: {
    total: number;
    running: number;
    stopped: number;
    autoStart: number;
    writableFlagged: number;
    flaggedServiceNames: Set<string>;
  };
  healthScore: number;
  ruleMatchCounts: Record<string, number>;
}
