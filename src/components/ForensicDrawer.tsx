import { useState } from 'react';
import { AlertFinding, AlertStatus, ProcessRecord, ServiceRecord } from '../types/telemetry';
import { getSeverityClasses, getStatusColor } from '../utils/formatters';

export type InspectorTarget =
  | { kind: 'alert'; alert: AlertFinding }
  | { kind: 'process'; process: ProcessRecord; parent?: ProcessRecord; relatedAlerts: AlertFinding[] }
  | { kind: 'service'; service: ServiceRecord; relatedAlerts: AlertFinding[] };

interface ForensicDrawerProps {
  target: InspectorTarget | null;
  onClose: () => void;
  onUpdateAlertStatus: (alertId: string, status: AlertStatus, analystNote?: string) => void;
  onAddIndicator: (
    listType: 'Allowlist' | 'Blocklist',
    indicatorType: 'Path' | 'SHA-256 Hash' | 'Signer' | 'Process Name',
    value: string,
    reason: string
  ) => void;
  onJumpToProcessTree?: (pid: number) => void;
}

export function ForensicDrawer({
  target,
  onClose,
  onUpdateAlertStatus,
  onAddIndicator,
  onJumpToProcessTree,
}: ForensicDrawerProps) {
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [noteDraft, setNoteDraft] = useState('');
  const [lastAlertId, setLastAlertId] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);

  if (!target) return null;

  if (target.kind === 'alert' && target.alert.id !== lastAlertId) {
    setLastAlertId(target.alert.id);
    setNoteDraft(target.alert.analystNote ?? '');
    setActionFeedback(null);
  }

  const handleCopy = (text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 1500);
  };

  const triggerIndicator = (
    listType: 'Allowlist' | 'Blocklist',
    indicatorType: 'Path' | 'SHA-256 Hash' | 'Signer' | 'Process Name',
    value: string,
    reason: string
  ) => {
    onAddIndicator(listType, indicatorType, value, reason);
    setActionFeedback(`Added to ${listType} (${indicatorType}).`);
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-light-primary/50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label="Forensic Evidence Inspector"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <aside className="w-full max-w-xl bg-light-surface-container-lowest border-l border-light-outline-variant h-full overflow-y-auto p-gutter-lg flex flex-col gap-gutter-md">
        <header className="flex items-start justify-between gap-gutter-sm border-b border-light-outline-variant pb-gutter-md">
          <div className="flex flex-col gap-gutter-xs min-w-0">
            <span className="font-label text-label-sm uppercase text-light-secondary">
              {target.kind === 'alert'
                ? `Investigation Lead · ${target.alert.ruleId}`
                : target.kind === 'process'
                ? `Process Forensic Profile · PID ${target.process.pid}`
                : `Service Audit Profile · ${target.service.name}`}
            </span>
            <h2 className="font-headline text-headline-md text-light-on-surface break-words">
              {target.kind === 'alert'
                ? target.alert.ruleName
                : target.kind === 'process'
                ? target.process.name
                : target.service.displayName}
            </h2>
          </div>
          <button
            type="button"
            aria-label="Close inspector"
            onClick={onClose}
            className="p-gutter-xs rounded text-light-on-surface-variant hover:bg-light-surface-container-low cursor-pointer shrink-0"
          >
            <span className="material-symbols-outlined text-headline-md" aria-hidden="true">
              close
            </span>
          </button>
        </header>

        {actionFeedback && (
          <div className="px-gutter-md py-gutter-sm rounded bg-light-success-container text-light-on-success-container font-body text-body-sm">
            {actionFeedback}
          </div>
        )}

        {target.kind === 'alert' && (
          <>
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <span
                className={`inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm font-label text-label-sm ${
                  getSeverityClasses(target.alert.severity).badge
                }`}
              >
                {target.alert.severity}
              </span>
              <span className="font-mono text-mono-sm text-light-on-surface-variant">
                {target.alert.mitreId} · {target.alert.mitreTactic}
              </span>
              <span className={`font-body text-body-sm ${getStatusColor(target.alert.status)}`}>
                · {target.alert.status}
              </span>
            </div>

            <div className="bg-light-surface-container-low rounded-md p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Affected Entity</span>
              <span className="font-mono text-mono-md text-light-on-surface">{target.alert.targetLabel}</span>
              <span className="font-body text-body-sm text-light-on-surface-variant mt-gutter-xs">
                {target.alert.evidence}
              </span>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <h3 className="font-label text-label-lg text-light-on-surface">Explainable Rule Rationale</h3>
              <p className="font-body text-body-sm text-light-on-surface-variant">{target.alert.rationale}</p>
            </div>

            {target.alert.path && (
              <div className="flex flex-col gap-gutter-xs">
                <h3 className="font-label text-label-lg text-light-on-surface">Executable / Binary Path</h3>
                <code className="font-mono text-mono-sm bg-light-surface-container-low border border-light-outline-variant rounded p-gutter-sm break-all text-light-on-surface">
                  {target.alert.path}
                </code>
              </div>
            )}

            {target.alert.sha256 && (
              <div className="flex flex-col gap-gutter-xs">
                <h3 className="font-label text-label-lg text-light-on-surface">SHA-256 Digest</h3>
                <code className="font-mono text-mono-sm bg-light-surface-container-low border border-light-outline-variant rounded p-gutter-sm break-all text-light-on-surface">
                  {target.alert.sha256}
                </code>
              </div>
            )}

            <div className="flex flex-col gap-gutter-xs">
              <div className="flex items-center justify-between gap-gutter-sm">
                <h3 className="font-label text-label-lg text-light-on-surface">
                  Read-Only Verification Command (PowerShell)
                </h3>
                <button
                  type="button"
                  onClick={() => handleCopy(target.alert.investigationCommand)}
                  className="font-label text-label-sm text-light-secondary hover:underline cursor-pointer"
                >
                  {copiedCmd ? 'Copied' : 'Copy Command'}
                </button>
              </div>
              <pre className="font-mono text-mono-sm bg-light-primary text-light-on-primary rounded p-gutter-md overflow-x-auto whitespace-pre-wrap break-all">
                {target.alert.investigationCommand}
              </pre>
            </div>

            <div className="border-t border-light-outline-variant pt-gutter-md flex flex-col gap-gutter-sm">
              <h3 className="font-label text-label-lg text-light-on-surface">Analyst Triage &amp; Notes</h3>
              <textarea
                rows={3}
                value={noteDraft}
                onChange={(e) => setNoteDraft(e.target.value)}
                placeholder="Document verification findings, ticket reference, or disposition rationale..."
                className="w-full rounded border border-light-outline-variant bg-light-surface-container-lowest p-gutter-sm font-body text-body-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
              />
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-gutter-xs">
                {(['Open', 'Acknowledged', 'Resolved', 'False Positive'] as AlertStatus[]).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => {
                      onUpdateAlertStatus(target.alert.id, st, noteDraft);
                      setActionFeedback(`Alert marked as ${st}.`);
                    }}
                    className={`px-gutter-sm py-gutter-xs rounded border font-label text-label-sm transition-colors duration-state-change cursor-pointer ${
                      target.alert.status === st
                        ? 'bg-light-secondary text-light-on-secondary border-light-secondary'
                        : 'bg-light-surface-container-lowest text-light-on-surface border-light-outline-variant hover:bg-light-surface-container-low'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            <div className="border-t border-light-outline-variant pt-gutter-md flex flex-wrap gap-gutter-sm">
              {target.alert.targetPid && onJumpToProcessTree && (
                <button
                  type="button"
                  onClick={() => {
                    onJumpToProcessTree(target.alert.targetPid!);
                    onClose();
                  }}
                  className="inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded border border-light-outline-variant text-light-on-surface hover:bg-light-surface-container-low font-label text-label-lg cursor-pointer"
                >
                  <span className="material-symbols-outlined text-headline-sm" aria-hidden="true">
                    account_tree
                  </span>
                  <span>Inspect in Process Tree</span>
                </button>
              )}
              {target.alert.path && (
                <button
                  type="button"
                  onClick={() =>
                    triggerIndicator(
                      'Allowlist',
                      'Path',
                      target.alert.path!,
                      `Allowlisted by analyst from ${target.alert.ruleId}`
                    )
                  }
                  className="inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded border border-light-outline-variant text-light-success hover:bg-light-surface-container-low font-label text-label-lg cursor-pointer"
                >
                  <span>Allowlist Path</span>
                </button>
              )}
            </div>
          </>
        )}

        {target.kind === 'process' && (
          <>
            <div className="grid grid-cols-2 gap-gutter-sm bg-light-surface-container-low rounded-md p-gutter-md">
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">PID / PPID</span>
                <span className="font-mono text-mono-md tabular-nums text-light-on-surface">
                  {target.process.pid} / {target.process.ppid}
                </span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">Parent Process</span>
                <span className="font-mono text-mono-sm text-light-on-surface">
                  {target.parent ? `${target.parent.name} (${target.parent.pid})` : 'System Root'}
                </span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">Account</span>
                <span className="font-mono text-mono-sm text-light-on-surface">{target.process.username}</span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">
                  Integrity / Session
                </span>
                <span className="font-body text-body-sm text-light-on-surface">
                  {target.process.integrityLevel} · Session {target.process.sessionId}
                </span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">Authenticode</span>
                <span
                  className={`font-label text-label-lg ${
                    target.process.signatureStatus === 'Valid' ? 'text-light-success' : 'text-light-high'
                  }`}
                >
                  {target.process.signatureStatus}
                </span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">CPU / Memory</span>
                <span className="font-mono text-mono-sm tabular-nums text-light-on-surface">
                  {target.process.cpuPercent.toFixed(1)}% · {target.process.memoryMb} MB
                </span>
              </div>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-lg text-light-on-surface">Signer Certificate</span>
              <span className="font-body text-body-sm text-light-on-surface-variant">{target.process.signer}</span>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-lg text-light-on-surface">Executable Path</span>
              <code className="font-mono text-mono-sm bg-light-surface-container-low border border-light-outline-variant rounded p-gutter-sm break-all">
                {target.process.path}
              </code>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-lg text-light-on-surface">Command Line</span>
              <pre className="font-mono text-mono-sm bg-light-primary text-light-on-primary rounded p-gutter-md whitespace-pre-wrap break-all">
                {target.process.commandLine}
              </pre>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-lg text-light-on-surface">SHA-256 Hash</span>
              <code className="font-mono text-mono-sm bg-light-surface-container-low border border-light-outline-variant rounded p-gutter-sm break-all">
                {target.process.sha256 || 'Not collected'}
              </code>
            </div>

            {target.relatedAlerts.length > 0 && (
              <div className="flex flex-col gap-gutter-xs border-t border-light-outline-variant pt-gutter-md">
                <h3 className="font-label text-label-lg text-light-on-surface">
                  Matched Detection Leads ({target.relatedAlerts.length})
                </h3>
                {target.relatedAlerts.map((al) => (
                  <div
                    key={al.id}
                    className="border border-light-outline-variant rounded p-gutter-sm flex flex-col gap-gutter-xs"
                  >
                    <div className="flex items-center justify-between gap-gutter-sm">
                      <span className="font-mono text-mono-sm text-light-on-surface">{al.ruleId}</span>
                      <span
                        className={`px-gutter-sm py-gutter-xs rounded-sm font-label text-label-sm ${
                          getSeverityClasses(al.severity).badge
                        }`}
                      >
                        {al.severity}
                      </span>
                    </div>
                    <p className="font-body text-body-sm text-light-on-surface-variant">{al.evidence}</p>
                  </div>
                ))}
              </div>
            )}

            <div className="border-t border-light-outline-variant pt-gutter-md flex flex-wrap gap-gutter-sm">
              {onJumpToProcessTree && (
                <button
                  type="button"
                  onClick={() => {
                    onJumpToProcessTree(target.process.pid);
                    onClose();
                  }}
                  className="px-gutter-md py-gutter-xs rounded bg-light-secondary text-light-on-secondary font-label text-label-lg hover:bg-light-primary cursor-pointer"
                >
                  Locate in Tree
                </button>
              )}
              <button
                type="button"
                onClick={() =>
                  triggerIndicator(
                    'Allowlist',
                    'Path',
                    target.process.path,
                    `Analyst verified benign executable ${target.process.name}`
                  )
                }
                className="px-gutter-md py-gutter-xs rounded border border-light-outline-variant text-light-success hover:bg-light-surface-container-low font-label text-label-lg cursor-pointer"
              >
                Allowlist Path
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerIndicator(
                    'Blocklist',
                    'SHA-256 Hash',
                    target.process.sha256 || target.process.path,
                    `Blocked suspicious process ${target.process.name} (PID ${target.process.pid})`
                  )
                }
                className="px-gutter-md py-gutter-xs rounded border border-light-outline-variant text-light-error hover:bg-light-error-container/40 font-label text-label-lg cursor-pointer"
              >
                Blocklist Hash
              </button>
            </div>
          </>
        )}

        {target.kind === 'service' && (
          <>
            <div className="grid grid-cols-2 gap-gutter-sm bg-light-surface-container-low rounded-md p-gutter-md">
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">
                  Service Name
                </span>
                <span className="font-mono text-mono-md text-light-on-surface">{target.service.name}</span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">
                  Runtime State
                </span>
                <span
                  className={`font-label text-label-lg ${
                    target.service.state === 'Running' ? 'text-light-success' : 'text-light-on-surface-variant'
                  }`}
                >
                  {target.service.state}
                </span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">Start Mode</span>
                <span className="font-body text-body-sm text-light-on-surface">{target.service.startMode}</span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">
                  Log On Account
                </span>
                <span className="font-mono text-mono-sm text-light-on-surface">{target.service.account}</span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">
                  User-Writable Path
                </span>
                <span
                  className={`font-label text-label-lg ${
                    target.service.pathWritableByUsers ? 'text-light-error' : 'text-light-success'
                  }`}
                >
                  {target.service.pathWritableByUsers ? 'Yes (High Risk)' : 'No'}
                </span>
              </div>
              <div>
                <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">
                  Unquoted Path
                </span>
                <span
                  className={`font-label text-label-lg ${
                    target.service.unquotedPath ? 'text-light-warning' : 'text-light-success'
                  }`}
                >
                  {target.service.unquotedPath ? 'Yes (Audit Lead)' : 'Quoted / Safe'}
                </span>
              </div>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-lg text-light-on-surface">Description</span>
              <p className="font-body text-body-sm text-light-on-surface-variant">{target.service.description}</p>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-lg text-light-on-surface">Binary Path</span>
              <code className="font-mono text-mono-sm bg-light-surface-container-low border border-light-outline-variant rounded p-gutter-sm break-all">
                {target.service.binaryPath}
              </code>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-lg text-light-on-surface">Read-Only ACL Audit Command</span>
              <pre className="font-mono text-mono-sm bg-light-primary text-light-on-primary rounded p-gutter-md whitespace-pre-wrap break-all">
                {`sc.exe qc "${target.service.name}"\nGet-Acl "${target.service.binaryPath.replace(/"/g, '')}" | Format-List`}
              </pre>
            </div>

            {target.relatedAlerts.length > 0 && (
              <div className="flex flex-col gap-gutter-xs border-t border-light-outline-variant pt-gutter-md">
                <h3 className="font-label text-label-lg text-light-on-surface">
                  Active Configuration Leads ({target.relatedAlerts.length})
                </h3>
                {target.relatedAlerts.map((al) => (
                  <div
                    key={al.id}
                    className="border border-light-outline-variant rounded p-gutter-sm flex flex-col gap-gutter-xs"
                  >
                    <div className="flex items-center justify-between gap-gutter-sm">
                      <span className="font-mono text-mono-sm text-light-on-surface">{al.ruleId}</span>
                      <span
                        className={`px-gutter-sm py-gutter-xs rounded-sm font-label text-label-sm ${
                          getSeverityClasses(al.severity).badge
                        }`}
                      >
                        {al.severity}
                      </span>
                    </div>
                    <p className="font-body text-body-sm text-light-on-surface-variant">{al.evidence}</p>
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </aside>
    </div>
  );
}
