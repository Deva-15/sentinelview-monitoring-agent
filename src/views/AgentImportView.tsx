import React, { useState } from 'react';
import { COLLECTOR_SCRIPT_PS1 } from '../data/baselineData';
import { validateImportedScanJson } from '../engine/detectionEngine';
import { ScanSnapshot } from '../types/telemetry';

interface AgentImportViewProps {
  currentScan: ScanSnapshot;
  onScanImported: (snapshot: ScanSnapshot) => void;
  onDownloadCollector: () => void;
  onDownloadSampleJson: () => void;
  onLoadSampleElevated: () => void;
  onResetBaseline: () => void;
}

export function AgentImportView({
  currentScan,
  onScanImported,
  onDownloadCollector,
  onDownloadSampleJson,
  onLoadSampleElevated,
  onResetBaseline,
}: AgentImportViewProps) {
  const [copied, setCopied] = useState(false);
  const [importMsg, setImportMsg] = useState<{ type: 'idle' | 'error' | 'success'; text: string }>({
    type: 'idle',
    text: '',
  });

  const handleCopyScript = () => {
    navigator.clipboard?.writeText(COLLECTOR_SCRIPT_PS1);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 15 * 1024 * 1024) {
      setImportMsg({ type: 'error', text: 'File exceeds the 15 MB client validation limit.' });
      return;
    }
    const reader = new FileReader();
    reader.onload = (ev) => {
      try {
        const snapshot = validateImportedScanJson(String(ev.target?.result ?? ''));
        onScanImported(snapshot);
        setImportMsg({
          type: 'success',
          text: `Loaded ${snapshot.system.hostname} (${snapshot.processes.length} processes, ${snapshot.services.length} services). Dashboard & alerts updated.`,
        });
      } catch (err) {
        setImportMsg({
          type: 'error',
          text: `Schema validation failed: ${err instanceof Error ? err.message : 'Invalid JSON'}`,
        });
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-lg items-start">
      {/* Left: Collector Script & Safety Guarantees */}
      <section className="xl:col-span-7 bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
        <header className="flex flex-wrap items-center justify-between gap-gutter-sm">
          <div>
            <h2 className="font-headline text-headline-md text-light-on-surface">
              Read-Only PowerShell Collector (SV-PS v2.4.1)
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Auditable script with zero process termination, zero registry writes, and zero outbound network calls.
            </p>
          </div>
          <div className="flex items-center gap-gutter-sm">
            <button
              type="button"
              onClick={handleCopyScript}
              className="px-gutter-sm py-gutter-xs rounded border border-light-outline-variant text-light-on-surface hover:bg-light-surface-container-low font-label text-label-sm cursor-pointer"
            >
              {copied ? 'Copied Script' : 'Copy Script'}
            </button>
            <button
              type="button"
              onClick={onDownloadCollector}
              className="inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-xs rounded bg-light-secondary text-light-on-secondary hover:bg-light-primary font-label text-label-sm cursor-pointer"
            >
              <span className="material-symbols-outlined text-body-md" aria-hidden="true">
                download
              </span>
              <span>Download .ps1</span>
            </button>
          </div>
        </header>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-gutter-sm">
          <div className="bg-light-surface-container-low rounded p-gutter-sm">
            <span className="font-label text-label-sm text-light-on-surface block">Read-Only CIM Queries</span>
            <span className="font-body text-label-sm text-light-on-surface-variant">
              Uses Get-CimInstance &amp; Get-AuthenticodeSignature only.
            </span>
          </div>
          <div className="bg-light-surface-container-low rounded p-gutter-sm">
            <span className="font-label text-label-sm text-light-on-surface block">Air-Gap Compatible</span>
            <span className="font-body text-label-sm text-light-on-surface-variant">
              Writes local UTF-8 JSON; no cloud telemetry upload.
            </span>
          </div>
          <div className="bg-light-surface-container-low rounded p-gutter-sm">
            <span className="font-label text-label-sm text-light-on-surface block">Execution Example</span>
            <code className="font-mono text-label-sm text-light-secondary">.\SentinelView-Collector.ps1</code>
          </div>
        </div>

        <pre className="bg-light-primary text-light-on-primary font-mono text-mono-sm rounded-md p-gutter-md max-h-[420px] overflow-auto leading-relaxed">
          {COLLECTOR_SCRIPT_PS1}
        </pre>
      </section>

      {/* Right: JSON Validation & Sample Datasets */}
      <section className="xl:col-span-5 flex flex-col gap-gutter-md">
        <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
          <header>
            <h2 className="font-headline text-headline-md text-light-on-surface">Import Endpoint Snapshot</h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Validate schema v2.x JSON output and evaluate active rules immediately.
            </p>
          </header>

          <label className="border-2 border-dashed border-light-outline-variant hover:border-light-secondary rounded-md p-gutter-xl bg-light-surface-container-low flex flex-col items-center justify-center gap-gutter-sm text-center cursor-pointer transition-colors duration-state-change">
            <span className="material-symbols-outlined text-headline-lg text-light-secondary" aria-hidden="true">
              cloud_upload
            </span>
            <span className="font-label text-label-lg text-light-on-surface">Select SentinelView JSON File</span>
            <span className="font-body text-body-sm text-light-on-surface-variant">
              Required keys: system, processes[], services[]
            </span>
            <input type="file" accept=".json,application/json" onChange={handleFile} className="sr-only" />
          </label>

          {importMsg.type !== 'idle' && (
            <div
              role="status"
              className={`rounded p-gutter-sm font-body text-body-sm ${
                importMsg.type === 'error'
                  ? 'bg-light-error-container text-light-on-error-container'
                  : 'bg-light-success-container text-light-on-success-container'
              }`}
            >
              {importMsg.text}
            </div>
          )}

          <div className="border-t border-light-outline-variant pt-gutter-md flex flex-col gap-gutter-sm">
            <h3 className="font-label text-label-lg text-light-on-surface">Test &amp; Verification Datasets</h3>
            <div className="flex flex-wrap gap-gutter-sm">
              <button
                type="button"
                onClick={onLoadSampleElevated}
                className="px-gutter-md py-gutter-xs rounded bg-light-primary text-light-on-primary hover:bg-light-secondary font-label text-label-sm cursor-pointer"
              >
                Load Sample Elevated Incident (WS-FIN-019)
              </button>
              <button
                type="button"
                onClick={onDownloadSampleJson}
                className="px-gutter-md py-gutter-xs rounded border border-light-outline-variant text-light-on-surface hover:bg-light-surface-container-low font-label text-label-sm cursor-pointer"
              >
                Download Sample JSON
              </button>
              {currentScan.provenance === 'imported' && (
                <button
                  type="button"
                  onClick={onResetBaseline}
                  className="px-gutter-md py-gutter-xs rounded border border-light-outline-variant text-light-warning hover:bg-light-warning-container/40 font-label text-label-sm cursor-pointer"
                >
                  Restore Demo Baseline (WS-CORP-042)
                </button>
              )}
            </div>
          </div>
        </article>

        <article className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-xs">
          <h3 className="font-headline text-headline-sm text-light-on-surface">Schema Validation Checklist</h3>
          <ul className="font-body text-body-sm text-light-on-surface-variant flex flex-col gap-gutter-xs mt-gutter-xs">
            <li>· UTF-8 JSON object under 15 MB file size limit</li>
            <li>· `system` metadata containing hostname, windowsVersion, username, architecture</li>
            <li>· `processes` array with pid, ppid, name, path, commandLine, signatureStatus</li>
            <li>· `services` array with name, state, startMode, account, binaryPath</li>
          </ul>
        </article>
      </section>
    </div>
  );
}
