import { NavRoute, ScanSnapshot } from '../types/telemetry';

interface TopHeaderProps {
  activeRoute: NavRoute;
  scan: ScanSnapshot;
  onDownloadCollector: () => void;
  onOpenImportModal: () => void;
}

const ROUTE_TITLES: Record<NavRoute, { title: string; subtitle: string }> = {
  home: {
    title: 'SentinelView Endpoint Security Console',
    subtitle: 'Read-only Windows telemetry workflow for process lineage, service auditing, and explainable detection leads.',
  },
  dashboard: {
    title: 'Windows Process & Service Threat Monitoring System',
    subtitle: 'Explainable, read-only endpoint telemetry for Windows processes, startup services, and rule-based investigation leads.',
  },
  'process-tree': {
    title: 'Windows Process Lineage Tree',
    subtitle: 'Inspect parent-child execution chains, privilege boundaries, and suspicious process spawns across the endpoint.',
  },
  'process-inventory': {
    title: 'Process Inventory & Signature Audit',
    subtitle: 'Searchable runtime catalog of active executables, Authenticode signers, SHA-256 hashes, and command-line arguments.',
  },
  'startup-services': {
    title: 'Windows Startup Services Audit',
    subtitle: 'Audit service runtime states, startup modes, privilege accounts, unquoted binary paths, and writable folder exposure.',
  },
  'security-alerts': {
    title: 'Security Alerts & Investigation Triage',
    subtitle: 'Review rule-based findings, document analyst notes, update alert dispositions, and copy read-only PowerShell verification commands.',
  },
  'detection-rules': {
    title: 'Explainable Detection Rule Catalog',
    subtitle: 'Transparent heuristics mapped to MITRE ATT&CK techniques. Toggle rules to dynamically recompute endpoint findings.',
  },
  'agent-import': {
    title: 'Read-Only Collector Agent & Scan Import',
    subtitle: 'Download the non-destructive PowerShell collector script and validate local JSON snapshots before analysis.',
  },
  'detection-reports': {
    title: 'Forensic Detection Reports & Export',
    subtitle: 'Generate executive summaries, export structured CSV/JSON artifacts, or print audit-ready endpoint reports.',
  },
  'scan-history': {
    title: 'Endpoint Scan History & Snapshot Comparison',
    subtitle: 'Review previous telemetry snapshots, compare findings delta across dates, and switch active inspection baselines.',
  },
  'allowlist-blocklist': {
    title: 'Allowlist & Blocklist Policy Manager',
    subtitle: 'Curate trusted executable paths, SHA-256 hashes, and signers or enforce custom blocklist indicators.',
  },
  'mitre-attack': {
    title: 'MITRE ATT&CK Coverage Matrix',
    subtitle: 'Map active Windows process and service findings directly to adversary tactics and sub-techniques.',
  },
  'portal-support': {
    title: 'Analyst Portal & Support Hub',
    subtitle: 'Direct SOC assistance, scheduled audit calendar, project submissions, documentation FAQs, and security engineering roles.',
  },
};

export function TopHeader({
  activeRoute,
  scan,
  onDownloadCollector,
  onOpenImportModal,
}: TopHeaderProps) {
  const meta = ROUTE_TITLES[activeRoute];
  const isImported = scan.provenance === 'imported';

  return (
    <header className="bg-light-surface-container-lowest border-b border-light-outline-variant px-gutter-lg py-gutter-md flex flex-wrap items-center justify-between gap-gutter-md">
      <div className="flex flex-col gap-gutter-xs min-w-0">
        <div className="flex flex-wrap items-center gap-gutter-sm">
          <h1 className="font-headline text-headline-lg text-light-on-surface text-balance">
            {meta.title}
          </h1>
          <span
            className={`inline-flex items-center gap-gutter-xs px-gutter-sm py-gutter-xs rounded-sm whitespace-nowrap shrink-0 ${
              isImported
                ? 'bg-light-success-container text-light-on-success-container'
                : 'bg-light-warning-container text-light-on-warning-container'
            }`}
          >
            <span className="material-symbols-outlined text-body-sm" aria-hidden="true">
              {isImported ? 'verified' : 'science'}
            </span>
            <span className="font-label text-label-sm">
              {isImported ? 'Imported Scan (Verified)' : 'Demo Baseline (Not Live Scan)'}
            </span>
          </span>
        </div>
        <p className="font-body text-body-sm text-light-on-surface-variant">{meta.subtitle}</p>
      </div>

      <div className="flex flex-wrap items-center gap-gutter-sm shrink-0">
        <button
          type="button"
          onClick={onDownloadCollector}
          className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-light-surface-container-lowest text-light-on-surface border border-light-outline-variant hover:bg-light-surface-container-low focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary transition-colors duration-state-change ease-state-change whitespace-nowrap shrink-0 cursor-pointer"
        >
          <span className="material-symbols-outlined text-headline-sm" aria-hidden="true">
            download
          </span>
          <span className="font-label text-label-lg">Download Collector</span>
        </button>

        <button
          type="button"
          onClick={onOpenImportModal}
          className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-light-secondary text-light-on-secondary hover:bg-light-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary transition-colors duration-state-change ease-state-change whitespace-nowrap shrink-0 cursor-pointer"
        >
          <span className="material-symbols-outlined text-headline-sm" aria-hidden="true">
            upload_file
          </span>
          <span className="font-label text-label-lg">Import Scan JSON</span>
        </button>
      </div>
    </header>
  );
}
