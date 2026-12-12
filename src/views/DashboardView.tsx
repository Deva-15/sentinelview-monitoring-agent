import { useState } from 'react';
import {
  AlertFinding,
  EvaluatedTelemetry,
  NavRoute,
  ScanSnapshot,
  Severity,
} from '../types/telemetry';
import { getSeverityClasses } from '../utils/formatters';

interface DashboardViewProps {
  scan: ScanSnapshot;
  telemetry: EvaluatedTelemetry;
  scanHistory: ScanSnapshot[];
  onNavigate: (route: NavRoute, options?: { severityFilter?: Severity }) => void;
  onInspectAlert: (alert: AlertFinding) => void;
}

const SEVERITY_ROWS: Array<{ key: Severity; label: string; barClass: string }> = [
  { key: 'Critical', label: 'Critical', barClass: 'bg-light-error' },
  { key: 'High', label: 'High', barClass: 'bg-light-high' },
  { key: 'Medium', label: 'Medium', barClass: 'bg-light-warning' },
  { key: 'Low', label: 'Low', barClass: 'bg-light-secondary' },
  { key: 'Informational', label: 'Informational', barClass: 'bg-light-outline' },
];

export function DashboardView({
  scan,
  telemetry,
  scanHistory,
  onNavigate,
  onInspectAlert,
}: DashboardViewProps) {
  const [hoveredPointIdx, setHoveredPointIdx] = useState<number | null>(null);
  const [showAllDashboardLeads, setShowAllDashboardLeads] = useState(false);

  // Donut chart geometry (r=46, circumference = 2 * pi * 46 ~= 289.026)
  const circumference = 2 * Math.PI * 46;
  const totalProcs = Math.max(1, telemetry.processStats.total);
  const signedLen = (telemetry.processStats.signedExpected / totalProcs) * circumference;
  const unsignedLen = (telemetry.processStats.unsignedReview / totalProcs) * circumference;
  const suspiciousLen = (telemetry.processStats.suspiciousChain / totalProcs) * circumference;

  // Trend chart points (last 5 scans)
  const recentScans = scanHistory.slice(-5);
  const trendPoints = recentScans.map((s, idx) => {
    const count =
      s.id === scan.id
        ? telemetry.totalActiveFindings
        : s.historicalTrendCount ?? Math.min(10, Math.max(1, Math.round(s.processes.length / 25)));
    const x = recentScans.length === 1 ? 210 : 35 + (idx * 360) / (recentScans.length - 1);
    const maxVal = 10;
    const y = 90 - Math.min(maxVal, count) * 6.5;
    return { x, y, count, label: s.shortDate, hostname: s.system.hostname, timestamp: s.timestamp };
  });

  const polylinePoints = trendPoints.map((p) => `${p.x.toFixed(0)},${p.y.toFixed(0)}`).join(' ');

  // Active investigation leads (prioritize SV-RULE-003, SV-RULE-007, SV-RULE-002 first to mirror baseline order, then remaining)
  const priorityOrder = ['SV-RULE-003', 'SV-RULE-007', 'SV-RULE-002', 'SV-RULE-001', 'SV-RULE-004'];
  const activeLeads = telemetry.alerts
    .filter((a) => a.status === 'Open' || a.status === 'Acknowledged')
    .slice()
    .sort((a, b) => {
      const ia = priorityOrder.indexOf(a.ruleId);
      const ib = priorityOrder.indexOf(b.ruleId);
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      return a.ruleId.localeCompare(b.ruleId);
    });

  const visibleLeads = showAllDashboardLeads ? activeLeads : activeLeads.slice(0, 3);
  const severityDenom = Math.max(1, telemetry.totalActiveFindings);

  return (
    <div className="flex flex-col gap-gutter-lg">
      {/* Device Information Strip */}
      <section
        aria-label="Target Device Telemetry"
        className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md"
      >
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-gutter-md">
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Hostname</span>
            <span className="font-mono text-mono-md text-light-on-surface">{scan.system.hostname}</span>
          </div>
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Windows Version</span>
            <span className="font-body text-body-sm text-light-on-surface">{scan.system.windowsVersion}</span>
          </div>
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Username</span>
            <span className="font-mono text-mono-sm text-light-on-surface">{scan.system.username}</span>
          </div>
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Architecture</span>
            <span className="font-mono text-mono-sm text-light-on-surface">{scan.system.architecture}</span>
          </div>
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Scan Timestamp</span>
            <span className="font-mono text-mono-sm tabular-nums text-light-on-surface">{scan.timestamp}</span>
          </div>
          <div className="flex flex-col gap-gutter-xs">
            <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Collector Version</span>
            <span className="font-mono text-mono-sm text-light-secondary">{scan.collectorVersion}</span>
          </div>
        </div>
      </section>

      {/* Primary KPI Summary Grid */}
      <section aria-label="Scan Summary Metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-gutter-md items-stretch">
        <button
          type="button"
          onClick={() => onNavigate('process-inventory')}
          className="text-left h-full bg-light-surface-container-lowest border border-light-outline-variant hover:border-light-secondary rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-sm transition-colors duration-state-change cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
        >
          <header className="w-full flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-lg text-light-on-surface-variant">Processes Analyzed</h2>
            <span className="material-symbols-outlined text-light-secondary text-headline-md" aria-hidden="true">
              memory
            </span>
          </header>
          <div className="w-full flex items-baseline justify-between gap-gutter-sm">
            <span className="font-display text-display-lg tabular-nums text-light-on-surface">
              {telemetry.processStats.total}
            </span>
            <span className="font-body text-body-sm text-light-high">
              {telemetry.processStats.suspiciousChain} suspicious
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('startup-services')}
          className="text-left h-full bg-light-surface-container-lowest border border-light-outline-variant hover:border-light-secondary rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-sm transition-colors duration-state-change cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
        >
          <header className="w-full flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-lg text-light-on-surface-variant">Services Audited</h2>
            <span className="material-symbols-outlined text-light-secondary text-headline-md" aria-hidden="true">
              settings_applications
            </span>
          </header>
          <div className="w-full flex items-baseline justify-between gap-gutter-sm">
            <span className="font-display text-display-lg tabular-nums text-light-on-surface">
              {telemetry.serviceStats.total}
            </span>
            <span className="font-body text-body-sm text-light-warning">
              {telemetry.serviceStats.writableFlagged} config leads
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('security-alerts')}
          className="text-left h-full bg-light-surface-container-lowest border border-light-outline-variant hover:border-light-secondary rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-sm transition-colors duration-state-change cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
        >
          <header className="w-full flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-lg text-light-on-surface-variant">Open / Resolved Alerts</h2>
            <span className="material-symbols-outlined text-light-error text-headline-md" aria-hidden="true">
              notifications_active
            </span>
          </header>
          <div className="w-full flex items-baseline justify-between gap-gutter-sm">
            <span className="font-display text-display-lg tabular-nums text-light-on-surface">
              {telemetry.openAlertsCount}
            </span>
            <span className="font-body text-body-sm text-light-success">
              {telemetry.resolvedTotalCount} resolved
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('detection-reports')}
          className="text-left h-full bg-light-surface-container-lowest border border-light-outline-variant hover:border-light-secondary rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-sm transition-colors duration-state-change cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
        >
          <header className="w-full flex items-center justify-between gap-gutter-sm">
            <h2 className="font-label text-label-lg text-light-on-surface-variant">System Health Score</h2>
            <span className="material-symbols-outlined text-light-success text-headline-md" aria-hidden="true">
              health_and_safety
            </span>
          </header>
          <div className="w-full flex items-baseline justify-between gap-gutter-sm">
            <span className="font-display text-display-lg tabular-nums text-light-on-surface">
              {telemetry.healthScore}%
            </span>
            <span className="font-body text-body-sm text-light-on-surface-variant">{scan.relativeScanText}</span>
          </div>
        </button>
      </section>

      {/* Visualizations Row 1: Findings by Severity + Process Risk */}
      <section aria-label="Telemetry Breakdown" className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-md items-stretch">
        <article className="lg:col-span-7 bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header className="flex items-center justify-between gap-gutter-sm">
            <div>
              <h2 className="font-headline text-headline-md text-light-on-surface">Findings by Severity</h2>
              <p className="font-body text-body-sm text-light-on-surface-variant">
                Rule-based investigation leads across active processes and services.
              </p>
            </div>
            <span className="font-mono text-mono-sm tabular-nums px-gutter-sm py-gutter-xs rounded bg-light-surface-container-low text-light-on-surface whitespace-nowrap shrink-0">
              {telemetry.totalActiveFindings} Total
            </span>
          </header>

          <div className="flex flex-col gap-gutter-sm">
            {SEVERITY_ROWS.map((row) => {
              const count = telemetry.severityCounts[row.key];
              const pct = telemetry.totalActiveFindings > 0 ? Math.round((count / severityDenom) * 100) : 0;
              return (
                <button
                  key={row.key}
                  type="button"
                  onClick={() => onNavigate('security-alerts', { severityFilter: row.key })}
                  className="grid grid-cols-12 items-center gap-gutter-sm text-left rounded hover:bg-light-surface-container-low/70 px-1 py-0.5 transition-colors duration-state-change cursor-pointer"
                >
                  <span className="col-span-3 font-label text-label-lg text-light-on-surface">{row.label}</span>
                  <div className="col-span-7 h-3 rounded-full bg-light-surface-container-low overflow-hidden">
                    <div
                      className={`h-3 rounded-full ${row.barClass} transition-all duration-surface-enter`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                  <span className="col-span-2 text-right font-mono text-mono-sm tabular-nums text-light-on-surface">
                    {count}
                  </span>
                </button>
              );
            })}
          </div>
        </article>

        {/* Process Risk & Signature Distribution */}
        <article className="lg:col-span-5 bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header>
            <h2 className="font-headline text-headline-md text-light-on-surface">Process Risk &amp; Signatures</h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Execution chain and Authenticode verification status.
            </p>
          </header>

          <div className="flex items-center gap-gutter-lg">
            <svg viewBox="0 0 120 120" className="w-28 h-28 shrink-0" role="img" aria-label="Process risk distribution chart">
              <circle cx="60" cy="60" r="46" fill="none" stroke="#E6EEFF" strokeWidth="14" />
              <circle
                cx="60"
                cy="60"
                r="46"
                fill="none"
                stroke="#006C4A"
                strokeWidth="14"
                strokeDasharray={`${signedLen.toFixed(1)} ${circumference.toFixed(1)}`}
                strokeDashoffset="0"
                transform="rotate(-90 60 60)"
              />
              <circle
                cx="60"
                cy="60"
                r="46"
                fill="none"
                stroke="#904D00"
                strokeWidth="14"
                strokeDasharray={`${unsignedLen.toFixed(1)} ${circumference.toFixed(1)}`}
                strokeDashoffset={(-signedLen).toFixed(1)}
                transform="rotate(-90 60 60)"
              />
              <circle
                cx="60"
                cy="60"
                r="46"
                fill="none"
                stroke="#BF0715"
                strokeWidth="14"
                strokeDasharray={`${suspiciousLen.toFixed(1)} ${circumference.toFixed(1)}`}
                strokeDashoffset={(-(signedLen + unsignedLen)).toFixed(1)}
                transform="rotate(-90 60 60)"
              />
              <text x="60" y="64" textAnchor="middle" className="font-headline text-headline-sm fill-light-on-surface">
                {telemetry.processStats.total}
              </text>
            </svg>

            <div className="flex-1 flex flex-col gap-gutter-xs">
              <div className="flex items-center justify-between gap-gutter-sm">
                <span className="flex items-center gap-gutter-xs font-body text-body-sm text-light-on-surface">
                  <span className="w-2.5 h-2.5 rounded-full bg-light-success shrink-0" />
                  Signed / Expected
                </span>
                <span className="font-mono text-mono-sm tabular-nums text-light-on-surface">
                  {telemetry.processStats.signedExpected}
                </span>
              </div>
              <div className="flex items-center justify-between gap-gutter-sm">
                <span className="flex items-center gap-gutter-xs font-body text-body-sm text-light-on-surface">
                  <span className="w-2.5 h-2.5 rounded-full bg-light-warning shrink-0" />
                  Unsigned / Review
                </span>
                <span className="font-mono text-mono-sm tabular-nums text-light-on-surface">
                  {telemetry.processStats.unsignedReview}
                </span>
              </div>
              <div className="flex items-center justify-between gap-gutter-sm">
                <span className="flex items-center gap-gutter-xs font-body text-body-sm text-light-on-surface">
                  <span className="w-2.5 h-2.5 rounded-full bg-light-error shrink-0" />
                  Suspicious Chain
                </span>
                <span className="font-mono text-mono-sm tabular-nums text-light-on-surface">
                  {telemetry.processStats.suspiciousChain}
                </span>
              </div>
            </div>
          </div>
        </article>
      </section>

      {/* Visualizations Row 2: Service Status + Detection Trends & Scan History */}
      <section
        aria-label="Service Status and Detection Trends"
        className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-md items-stretch"
      >
        <article className="lg:col-span-5 bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header>
            <h2 className="font-headline text-headline-md text-light-on-surface">Service Status &amp; Startup</h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Audited Windows services by runtime state and path posture.
            </p>
          </header>
          <div className="grid grid-cols-2 gap-gutter-sm">
            <div className="bg-light-surface-container-low rounded p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Running</span>
              <span className="font-headline text-headline-lg tabular-nums text-light-success">
                {telemetry.serviceStats.running}
              </span>
            </div>
            <div className="bg-light-surface-container-low rounded p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Stopped</span>
              <span className="font-headline text-headline-lg tabular-nums text-light-on-surface">
                {telemetry.serviceStats.stopped}
              </span>
            </div>
            <div className="bg-light-surface-container-low rounded p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Auto-Start</span>
              <span className="font-headline text-headline-lg tabular-nums text-light-secondary">
                {telemetry.serviceStats.autoStart}
              </span>
            </div>
            <div className="bg-light-warning-container rounded p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-light-on-warning-container">
                Writable / Flagged
              </span>
              <span className="font-headline text-headline-lg tabular-nums text-light-on-warning-container">
                {telemetry.serviceStats.writableFlagged}
              </span>
            </div>
          </div>
        </article>

        {/* Detection Trends & Scan History */}
        <article className="lg:col-span-7 bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header className="flex items-center justify-between gap-gutter-sm">
            <div>
              <h2 className="font-headline text-headline-md text-light-on-surface">Detection Trends &amp; Scan History</h2>
              <p className="font-body text-body-sm text-light-on-surface-variant">
                {hoveredPointIdx !== null && trendPoints[hoveredPointIdx]
                  ? `${trendPoints[hoveredPointIdx].hostname} (${trendPoints[hoveredPointIdx].label}): ${trendPoints[hoveredPointIdx].count} active findings`
                  : 'Findings count across recent endpoint collections.'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('scan-history')}
              className="font-label text-label-sm text-light-secondary hover:underline whitespace-nowrap shrink-0 cursor-pointer"
            >
              Last {recentScans.length} Scans
            </button>
          </header>

          <div className="w-full overflow-hidden">
            <svg viewBox="0 0 420 110" className="w-full h-28" role="img" aria-label="Detection trends across recent scans">
              <line x1="20" y1="20" x2="400" y2="20" stroke="#E0E2EA" strokeDasharray="3 3" />
              <line x1="20" y1="55" x2="400" y2="55" stroke="#E0E2EA" strokeDasharray="3 3" />
              <line x1="20" y1="90" x2="400" y2="90" stroke="#C3C6CE" />
              <polyline fill="none" stroke="#006398" strokeWidth="2.5" points={polylinePoints} />
              {trendPoints.map((pt, idx) => {
                const isPeak = pt.count >= 8;
                const isHovered = hoveredPointIdx === idx;
                return (
                  <g
                    key={`${pt.label}-${idx}`}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredPointIdx(idx)}
                    onMouseLeave={() => setHoveredPointIdx(null)}
                    onClick={() => onNavigate('scan-history')}
                  >
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={isHovered ? 6 : 4}
                      fill={isPeak ? '#BF0715' : '#006398'}
                    />
                    <text
                      x={pt.x}
                      y="104"
                      textAnchor="middle"
                      className="font-mono text-mono-sm fill-light-on-surface-variant"
                    >
                      {pt.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </article>
      </section>

      {/* Active Investigation Leads Table */}
      <section
        aria-label="Recent Investigation Leads"
        className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md overflow-hidden"
      >
        <header className="px-gutter-lg py-gutter-md border-b border-light-outline-variant flex flex-wrap items-center justify-between gap-gutter-sm">
          <div>
            <h2 className="font-headline text-headline-md text-light-on-surface">Active Investigation Leads</h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Rule-based findings require analyst review; rules do not guarantee malware detection.
            </p>
          </div>
          <div className="flex items-center gap-gutter-md">
            {activeLeads.length > 3 && (
              <button
                type="button"
                onClick={() => setShowAllDashboardLeads((prev) => !prev)}
                className="font-label text-label-sm text-light-on-surface-variant hover:text-light-on-surface cursor-pointer"
              >
                {showAllDashboardLeads ? 'Show Top 3' : `Show All (${activeLeads.length})`}
              </button>
            )}
            <button
              type="button"
              onClick={() => onNavigate('security-alerts')}
              className="font-label text-label-lg text-light-secondary hover:underline whitespace-nowrap cursor-pointer"
            >
              View All Alerts
            </button>
          </div>
        </header>

        <div className="w-full overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-light-surface-container-low border-b border-light-outline-variant">
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Rule ID</span>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <span className="font-label text-label-sm uppercase text-light-on-surface-variant">
                    Affected Process / Service
                  </span>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <span className="font-label text-label-sm uppercase text-light-on-surface-variant">
                    Evidence Lead
                  </span>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Severity</span>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Status</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-light-outline-variant">
              {visibleLeads.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-gutter-lg py-gutter-xl text-center">
                    <p className="font-body text-body-md text-light-on-surface">
                      No open investigation leads on the current baseline.
                    </p>
                    <p className="font-body text-body-sm text-light-on-surface-variant mt-gutter-xs">
                      All findings are resolved or filtered by active detection rules and allowlists.
                    </p>
                  </td>
                </tr>
              ) : (
                visibleLeads.map((lead) => {
                  const sevStyle = getSeverityClasses(lead.severity);
                  return (
                    <tr
                      key={lead.id}
                      onClick={() => onInspectAlert(lead)}
                      className="hover:bg-light-surface-container-low transition-colors duration-state-change cursor-pointer"
                    >
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <span className="font-mono text-mono-sm text-light-on-surface">{lead.ruleId}</span>
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <span className="font-mono text-mono-sm text-light-on-surface">{lead.targetLabel}</span>
                      </td>
                      <td className="px-gutter-md py-gutter-sm">
                        <span className="font-body text-body-sm text-light-on-surface-variant">{lead.evidence}</span>
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <span
                          className={`inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm ${sevStyle.badge}`}
                        >
                          <span className="font-label text-label-sm">{lead.severity}</span>
                        </span>
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <span className="font-body text-body-sm text-light-on-surface">{lead.status}</span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
