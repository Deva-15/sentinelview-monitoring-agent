import { EvaluatedTelemetry, NavRoute, ScanSnapshot } from '../types/telemetry';

interface HomeViewProps {
  scan: ScanSnapshot;
  telemetry: EvaluatedTelemetry;
  onNavigate: (route: NavRoute) => void;
  onOpenImportModal: () => void;
  onDownloadCollector: () => void;
  onLoadSampleElevated: () => void;
  onResetBaseline: () => void;
}

export function HomeView({
  scan,
  telemetry,
  onNavigate,
  onOpenImportModal,
  onDownloadCollector,
  onLoadSampleElevated,
  onResetBaseline,
}: HomeViewProps) {
  return (
    <div className="flex flex-col gap-gutter-lg">
      {/* Operational Overview Banner */}
      <section className="bg-light-primary text-light-on-primary rounded-md p-gutter-xl flex flex-col lg:flex-row lg:items-center justify-between gap-gutter-lg">
        <div className="flex flex-col gap-gutter-sm max-w-2xl">
          <span className="font-label text-label-sm uppercase text-light-secondary-container">
            Read-Only Endpoint Forensics · Zero Agent Footprint
          </span>
          <h2 className="font-headline text-headline-lg text-light-on-primary text-balance">
            Explainable Windows Process &amp; Service Triage Without Invasive Kernel Drivers
          </h2>
          <p className="font-body text-body-md text-light-on-primary-container">
            SentinelView ingests read-only PowerShell JSON snapshots locally in your browser, correlates execution
            lineage against transparent detection heuristics, and produces verifiable investigation leads mapped to
            MITRE ATT&amp;CK.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('dashboard')}
            className="inline-flex items-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-light-secondary text-light-on-secondary hover:bg-light-secondary-container hover:text-light-on-secondary-container font-label text-label-lg transition-colors duration-state-change cursor-pointer"
          >
            <span className="material-symbols-outlined text-headline-sm" aria-hidden="true">
              dashboard
            </span>
            <span>Open Telemetry Dashboard</span>
          </button>
          <button
            type="button"
            onClick={onOpenImportModal}
            className="inline-flex items-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-light-primary-container text-light-on-primary hover:bg-light-on-primary/15 font-label text-label-lg transition-colors duration-state-change cursor-pointer"
          >
            <span className="material-symbols-outlined text-headline-sm" aria-hidden="true">
              upload_file
            </span>
            <span>Import Scan JSON</span>
          </button>
        </div>
      </section>

      {/* 3-Step Read-Only Workflow */}
      <section aria-label="Collector Workflow" className="grid grid-cols-1 md:grid-cols-3 gap-gutter-md">
        <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-mono text-mono-sm text-light-secondary">01. Collect</span>
            <h3 className="font-headline text-headline-md text-light-on-surface">Download Read-Only Collector</h3>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Export the auditable PowerShell collector script (SV-PS v2.4.1). It queries WMI/CIM processes, service
              ACLs, and Authenticode signatures with zero system changes.
            </p>
          </div>
          <button
            type="button"
            onClick={onDownloadCollector}
            className="self-start font-label text-label-lg text-light-secondary hover:underline cursor-pointer"
          >
            Download SentinelView-Collector.ps1
          </button>
        </article>

        <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-mono text-mono-sm text-light-secondary">02. Validate &amp; Correlate</span>
            <h3 className="font-headline text-headline-md text-light-on-surface">Import Snapshot Locally</h3>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Drop the exported JSON snapshot into SentinelView. Schema checks verify required fields and immediately
              evaluate all active rules and allowlist policies.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-gutter-md">
            <button
              type="button"
              onClick={onLoadSampleElevated}
              className="font-label text-label-lg text-light-secondary hover:underline cursor-pointer"
            >
              Load Sample Incident Scan
            </button>
            {scan.provenance === 'imported' && (
              <button
                type="button"
                onClick={onResetBaseline}
                className="font-label text-label-sm text-light-on-surface-variant hover:text-light-on-surface cursor-pointer"
              >
                Reset to Baseline
              </button>
            )}
          </div>
        </article>

        <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-mono text-mono-sm text-light-secondary">03. Investigate &amp; Report</span>
            <h3 className="font-headline text-headline-md text-light-on-surface">Triage &amp; Export Evidence</h3>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Trace parent-child process trees, inspect writable service paths, document analyst notes, and export
              audit-ready CSV, JSON, or printable PDF reports.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('detection-reports')}
            className="self-start font-label text-label-lg text-light-secondary hover:underline cursor-pointer"
          >
            Open Detection Reports
          </button>
        </article>
      </section>

      {/* Active Snapshot Quick Access */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
        <header className="flex flex-wrap items-center justify-between gap-gutter-sm border-b border-light-outline-variant pb-gutter-md">
          <div>
            <h2 className="font-headline text-headline-md text-light-on-surface">
              Active Workspace Snapshot: <span className="font-mono">{scan.system.hostname}</span>
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              {scan.system.windowsVersion} · {scan.system.username} · Captured {scan.timestamp}
            </p>
          </div>
          <span className="font-mono text-mono-md tabular-nums text-light-on-surface">
            Health Score: <strong>{telemetry.healthScore}%</strong>
          </span>
        </header>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-gutter-md">
          <button
            type="button"
            onClick={() => onNavigate('process-tree')}
            className="p-gutter-md rounded border border-light-outline-variant hover:border-light-secondary bg-light-surface-container-low/50 text-left flex flex-col gap-gutter-xs transition-colors duration-state-change cursor-pointer"
          >
            <span className="material-symbols-outlined text-light-secondary text-headline-md" aria-hidden="true">
              account_tree
            </span>
            <span className="font-headline text-headline-sm text-light-on-surface">Process Tree</span>
            <span className="font-body text-body-sm text-light-on-surface-variant tabular-nums">
              {telemetry.processStats.suspiciousChain} suspicious chains across {telemetry.processStats.total} processes
            </span>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('startup-services')}
            className="p-gutter-md rounded border border-light-outline-variant hover:border-light-secondary bg-light-surface-container-low/50 text-left flex flex-col gap-gutter-xs transition-colors duration-state-change cursor-pointer"
          >
            <span className="material-symbols-outlined text-light-secondary text-headline-md" aria-hidden="true">
              settings_applications
            </span>
            <span className="font-headline text-headline-sm text-light-on-surface">Startup Services</span>
            <span className="font-body text-body-sm text-light-on-surface-variant tabular-nums">
              {telemetry.serviceStats.writableFlagged} config leads out of {telemetry.serviceStats.total} audited
            </span>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('security-alerts')}
            className="p-gutter-md rounded border border-light-outline-variant hover:border-light-secondary bg-light-surface-container-low/50 text-left flex flex-col gap-gutter-xs transition-colors duration-state-change cursor-pointer"
          >
            <span className="material-symbols-outlined text-light-error text-headline-md" aria-hidden="true">
              notifications_active
            </span>
            <span className="font-headline text-headline-sm text-light-on-surface">Security Alerts</span>
            <span className="font-body text-body-sm text-light-on-surface-variant tabular-nums">
              {telemetry.openAlertsCount} active leads ({telemetry.severityCounts.Critical} critical)
            </span>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('mitre-attack')}
            className="p-gutter-md rounded border border-light-outline-variant hover:border-light-secondary bg-light-surface-container-low/50 text-left flex flex-col gap-gutter-xs transition-colors duration-state-change cursor-pointer"
          >
            <span className="material-symbols-outlined text-light-secondary text-headline-md" aria-hidden="true">
              grid_view
            </span>
            <span className="font-headline text-headline-sm text-light-on-surface">MITRE ATT&amp;CK</span>
            <span className="font-body text-body-sm text-light-on-surface-variant">
              View mapped adversary tactics &amp; detection rule coverage
            </span>
          </button>
        </div>
      </section>
    </div>
  );
}
