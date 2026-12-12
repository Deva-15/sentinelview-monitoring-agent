import { useState } from 'react';
import { EvaluatedTelemetry, ScanSnapshot } from '../types/telemetry';
import { getSeverityClasses, triggerFileDownload } from '../utils/formatters';

interface DetectionReportsViewProps {
  scan: ScanSnapshot;
  telemetry: EvaluatedTelemetry;
}

export function DetectionReportsView({ scan, telemetry }: DetectionReportsViewProps) {
  const [includeMeta, setIncludeMeta] = useState(true);
  const [includeAlerts, setIncludeAlerts] = useState(true);
  const [includeSuspiciousProcs, setIncludeSuspiciousProcs] = useState(true);
  const [includeFlaggedSvcs, setIncludeFlaggedSvcs] = useState(true);

  const suspiciousProcs = scan.processes.filter((p) => telemetry.processStats.suspiciousPids.has(p.pid));
  const flaggedSvcs = scan.services.filter((s) => telemetry.serviceStats.flaggedServiceNames.has(s.name));

  const exportJsonReport = () => {
    const report = {
      generatedAt: new Date().toISOString(),
      provenance: scan.provenance,
      healthScore: telemetry.healthScore,
      system: includeMeta ? scan.system : undefined,
      summary: {
        processesAnalyzed: telemetry.processStats.total,
        suspiciousProcesses: telemetry.processStats.suspiciousChain,
        servicesAudited: telemetry.serviceStats.total,
        flaggedServices: telemetry.serviceStats.writableFlagged,
        activeFindings: telemetry.totalActiveFindings,
        severityCounts: telemetry.severityCounts,
      },
      findings: includeAlerts ? telemetry.alerts : undefined,
      suspiciousProcesses: includeSuspiciousProcs ? suspiciousProcs : undefined,
      flaggedServices: includeFlaggedSvcs ? flaggedSvcs : undefined,
    };
    triggerFileDownload(
      `SentinelView-Report-${scan.system.hostname}-${scan.shortDate.replace(/\W+/g, '')}.json`,
      JSON.stringify(report, null, 2),
      'application/json'
    );
  };

  const exportCsvFindings = () => {
    const header = ['Rule ID', 'Severity', 'Status', 'Target Type', 'Target', 'MITRE ID', 'Evidence', 'Path'];
    const escape = (v: string) => `"${(v ?? '').replace(/"/g, '""')}"`;
    const rows = telemetry.alerts.map((a) =>
      [a.ruleId, a.severity, a.status, a.targetType, a.targetLabel, a.mitreId, a.evidence, a.path ?? '']
        .map(escape)
        .join(',')
    );
    triggerFileDownload(
      `SentinelView-Findings-${scan.system.hostname}.csv`,
      [header.join(','), ...rows].join('\n'),
      'text/csv;charset=utf-8'
    );
  };

  return (
    <div className="flex flex-col gap-gutter-lg">
      {/* Report Configuration & Export Controls */}
      <section className="no-print bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex flex-wrap items-center gap-gutter-md">
          <span className="font-label text-label-lg text-light-on-surface">Include Sections:</span>
          {[
            { label: 'Device Metadata', checked: includeMeta, set: setIncludeMeta },
            { label: 'Investigation Leads', checked: includeAlerts, set: setIncludeAlerts },
            { label: 'Suspicious Processes', checked: includeSuspiciousProcs, set: setIncludeSuspiciousProcs },
            { label: 'Flagged Services', checked: includeFlaggedSvcs, set: setIncludeFlaggedSvcs },
          ].map((opt) => (
            <label key={opt.label} className="inline-flex items-center gap-gutter-xs font-body text-body-sm text-light-on-surface cursor-pointer">
              <input
                type="checkbox"
                checked={opt.checked}
                onChange={(e) => opt.set(e.target.checked)}
                className="rounded border-light-outline-variant text-light-secondary focus:ring-light-secondary"
              />
              <span>{opt.label}</span>
            </label>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm">
          <button
            type="button"
            onClick={exportCsvFindings}
            className="px-gutter-md py-gutter-xs rounded border border-light-outline-variant text-light-on-surface hover:bg-light-surface-container-low font-label text-label-sm cursor-pointer"
          >
            Export CSV Findings
          </button>
          <button
            type="button"
            onClick={exportJsonReport}
            className="px-gutter-md py-gutter-xs rounded border border-light-outline-variant text-light-on-surface hover:bg-light-surface-container-low font-label text-label-sm cursor-pointer"
          >
            Export JSON Report
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded bg-light-secondary text-light-on-secondary hover:bg-light-primary font-label text-label-sm cursor-pointer"
          >
            <span className="material-symbols-outlined text-body-md" aria-hidden="true">
              print
            </span>
            <span>Print / Save PDF</span>
          </button>
        </div>
      </section>

      {/* Printable Report Preview */}
      <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-xl flex flex-col gap-gutter-lg">
        <header className="border-b border-light-outline-variant pb-gutter-md flex flex-wrap items-start justify-between gap-gutter-md">
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm uppercase text-light-secondary">
              SentinelView Forensic Assessment Report
            </span>
            <h2 className="font-headline text-headline-lg text-light-on-surface">
              Endpoint Posture Report — {scan.system.hostname}
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Scan Timestamp: <span className="font-mono">{scan.timestamp}</span> · Collector:{' '}
              <span className="font-mono">{scan.collectorVersion}</span> · Provenance:{' '}
              {scan.provenance === 'imported' ? 'Imported Scan (Verified)' : 'Demo Baseline'}
            </p>
          </div>
          <div className="text-right">
            <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">
              System Health Score
            </span>
            <span className="font-display text-display-lg tabular-nums text-light-on-surface">
              {telemetry.healthScore}%
            </span>
          </div>
        </header>

        {includeMeta && (
          <section className="grid grid-cols-2 md:grid-cols-4 gap-gutter-md bg-light-surface-container-low rounded p-gutter-md">
            <div>
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">OS Version</span>
              <span className="font-body text-body-sm text-light-on-surface">{scan.system.windowsVersion}</span>
            </div>
            <div>
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">User Context</span>
              <span className="font-mono text-mono-sm text-light-on-surface">{scan.system.username}</span>
            </div>
            <div>
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">Processes Analyzed</span>
              <span className="font-mono text-mono-md tabular-nums text-light-on-surface">
                {telemetry.processStats.total} ({telemetry.processStats.suspiciousChain} suspicious)
              </span>
            </div>
            <div>
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant block">Services Audited</span>
              <span className="font-mono text-mono-md tabular-nums text-light-on-surface">
                {telemetry.serviceStats.total} ({telemetry.serviceStats.writableFlagged} flagged)
              </span>
            </div>
          </section>
        )}

        {includeAlerts && (
          <section className="flex flex-col gap-gutter-sm">
            <h3 className="font-headline text-headline-md text-light-on-surface">
              Investigation Leads Summary ({telemetry.alerts.length})
            </h3>
            <div className="overflow-x-auto border border-light-outline-variant rounded">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-light-surface-container-low border-b border-light-outline-variant">
                    <th className="px-gutter-sm py-gutter-xs font-label text-label-sm uppercase text-light-on-surface-variant">Rule</th>
                    <th className="px-gutter-sm py-gutter-xs font-label text-label-sm uppercase text-light-on-surface-variant">Target</th>
                    <th className="px-gutter-sm py-gutter-xs font-label text-label-sm uppercase text-light-on-surface-variant">Evidence</th>
                    <th className="px-gutter-sm py-gutter-xs font-label text-label-sm uppercase text-light-on-surface-variant">Severity</th>
                    <th className="px-gutter-sm py-gutter-xs font-label text-label-sm uppercase text-light-on-surface-variant">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-light-outline-variant">
                  {telemetry.alerts.map((a) => (
                    <tr key={a.id}>
                      <td className="px-gutter-sm py-gutter-xs font-mono text-mono-sm whitespace-nowrap">{a.ruleId}</td>
                      <td className="px-gutter-sm py-gutter-xs font-mono text-mono-sm whitespace-nowrap">{a.targetLabel}</td>
                      <td className="px-gutter-sm py-gutter-xs font-body text-body-sm text-light-on-surface-variant">{a.evidence}</td>
                      <td className="px-gutter-sm py-gutter-xs whitespace-nowrap">
                        <span className={`px-gutter-sm py-0.5 rounded-sm font-label text-label-sm ${getSeverityClasses(a.severity).badge}`}>
                          {a.severity}
                        </span>
                      </td>
                      <td className="px-gutter-sm py-gutter-xs font-body text-body-sm whitespace-nowrap">{a.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {includeSuspiciousProcs && suspiciousProcs.length > 0 && (
          <section className="flex flex-col gap-gutter-sm">
            <h3 className="font-headline text-headline-md text-light-on-surface">
              Flagged Process Artifacts ({suspiciousProcs.length})
            </h3>
            <div className="flex flex-col gap-gutter-xs">
              {suspiciousProcs.map((p) => (
                <div key={p.pid} className="border border-light-outline-variant rounded p-gutter-md flex flex-col gap-gutter-xs">
                  <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                    <span className="font-mono text-mono-md font-semibold text-light-on-surface">
                      {p.name} (PID {p.pid} · PPID {p.ppid})
                    </span>
                    <span className="font-mono text-mono-sm text-light-on-surface-variant">{p.signatureStatus}</span>
                  </div>
                  <code className="font-mono text-mono-sm text-light-on-surface-variant break-all">{p.commandLine}</code>
                </div>
              ))}
            </div>
          </section>
        )}

        {includeFlaggedSvcs && flaggedSvcs.length > 0 && (
          <section className="flex flex-col gap-gutter-sm">
            <h3 className="font-headline text-headline-md text-light-on-surface">
              Flagged Service Configurations ({flaggedSvcs.length})
            </h3>
            <div className="flex flex-col gap-gutter-xs">
              {flaggedSvcs.map((s) => (
                <div key={s.name} className="border border-light-outline-variant rounded p-gutter-md flex flex-col gap-gutter-xs">
                  <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                    <span className="font-mono text-mono-md font-semibold text-light-on-surface">
                      {s.name} ({s.displayName})
                    </span>
                    <span className="font-mono text-mono-sm text-light-on-surface-variant">
                      {s.startMode} · {s.account}
                    </span>
                  </div>
                  <code className="font-mono text-mono-sm text-light-on-surface-variant break-all">{s.binaryPath}</code>
                </div>
              ))}
            </div>
          </section>
        )}

        <footer className="border-t border-light-outline-variant pt-gutter-md font-body text-label-sm text-light-on-surface-variant">
          Disclaimer: SentinelView reports explainable, rule-based investigation leads derived from read-only telemetry.
          Findings require analyst verification and do not constitute automated malware verdicts.
        </footer>
      </article>
    </div>
  );
}
