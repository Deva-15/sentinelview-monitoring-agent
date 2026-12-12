import { useState } from 'react';
import { evaluateScanTelemetry } from '../engine/detectionEngine';
import { AllowBlockEntry, DetectionRule, ScanSnapshot } from '../types/telemetry';

interface ScanHistoryViewProps {
  history: ScanSnapshot[];
  activeScanId: string;
  rules: DetectionRule[];
  allowBlockList: AllowBlockEntry[];
  onSelectScan: (scanId: string) => void;
  onOpenImportModal: () => void;
}

export function ScanHistoryView({
  history,
  activeScanId,
  rules,
  allowBlockList,
  onSelectScan,
  onOpenImportModal,
}: ScanHistoryViewProps) {
  const [compareIds, setCompareIds] = useState<[string, string]>(() => {
    const last = history[history.length - 1]?.id ?? '';
    const prev = history[Math.max(0, history.length - 2)]?.id ?? last;
    return [prev, last];
  });

  const evaluatedById = new Map(
    history.map((s) => [s.id, evaluateScanTelemetry(s, rules, allowBlockList, {})])
  );

  const scanA = history.find((h) => h.id === compareIds[0]) ?? history[0];
  const scanB = history.find((h) => h.id === compareIds[1]) ?? history[history.length - 1];
  const evalA = scanA ? evaluatedById.get(scanA.id) : undefined;
  const evalB = scanB ? evaluatedById.get(scanB.id) : undefined;

  const alertDelta = (evalB?.totalActiveFindings ?? 0) - (evalA?.totalActiveFindings ?? 0);
  const procDelta = (evalB?.processStats.total ?? 0) - (evalA?.processStats.total ?? 0);

  return (
    <div className="flex flex-col gap-gutter-lg">
      {/* Snapshot Table */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md overflow-hidden">
        <header className="px-gutter-lg py-gutter-md border-b border-light-outline-variant flex flex-wrap items-center justify-between gap-gutter-sm">
          <div>
            <h2 className="font-headline text-headline-md text-light-on-surface">Stored Endpoint Snapshots</h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Select any snapshot to inspect its full process tree, services, and rule-based findings.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenImportModal}
            className="px-gutter-md py-gutter-xs rounded bg-light-secondary text-light-on-secondary hover:bg-light-primary font-label text-label-sm cursor-pointer"
          >
            Import New Scan
          </button>
        </header>

        <div className="w-full overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-light-surface-container-low border-b border-light-outline-variant">
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Timestamp
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Hostname / Provenance
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant text-right">
                  Processes
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant text-right">
                  Services
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant text-right">
                  Findings
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant text-right">
                  Health
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant text-right">
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-light-outline-variant">
              {history
                .slice()
                .reverse()
                .map((snap) => {
                  const ev = evaluatedById.get(snap.id);
                  const isActive = snap.id === activeScanId;
                  return (
                    <tr
                      key={snap.id}
                      className={isActive ? 'bg-light-surface-container-low/80' : 'hover:bg-light-surface-container-low'}
                    >
                      <td className="px-gutter-md py-gutter-sm font-mono text-mono-sm tabular-nums text-light-on-surface whitespace-nowrap">
                        {snap.timestamp}
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <div className="flex items-center gap-gutter-sm">
                          <span className="font-mono text-mono-sm font-semibold text-light-on-surface">
                            {snap.system.hostname}
                          </span>
                          <span
                            className={`px-gutter-sm py-0.5 rounded-sm font-label text-label-sm ${
                              snap.provenance === 'imported'
                                ? 'bg-light-success-container text-light-on-success-container'
                                : 'bg-light-warning-container text-light-on-warning-container'
                            }`}
                          >
                            {snap.provenance === 'imported' ? 'Imported' : 'Baseline'}
                          </span>
                        </div>
                      </td>
                      <td className="px-gutter-md py-gutter-sm text-right font-mono text-mono-sm tabular-nums text-light-on-surface">
                        {snap.processes.length}
                      </td>
                      <td className="px-gutter-md py-gutter-sm text-right font-mono text-mono-sm tabular-nums text-light-on-surface">
                        {snap.services.length}
                      </td>
                      <td className="px-gutter-md py-gutter-sm text-right font-mono text-mono-sm tabular-nums text-light-on-surface">
                        {ev?.totalActiveFindings ?? 0}
                      </td>
                      <td className="px-gutter-md py-gutter-sm text-right font-mono text-mono-sm tabular-nums text-light-on-surface">
                        {ev?.healthScore ?? 100}%
                      </td>
                      <td className="px-gutter-md py-gutter-sm text-right whitespace-nowrap">
                        {isActive ? (
                          <span className="font-label text-label-sm text-light-success">Active Snapshot</span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => onSelectScan(snap.id)}
                            className="px-gutter-sm py-1 rounded border border-light-outline-variant text-light-secondary hover:bg-light-surface-container-lowest font-label text-label-sm cursor-pointer"
                          >
                            Load Snapshot
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Snapshot Delta Comparison */}
      {scanA && scanB && evalA && evalB && (
        <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
          <header className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <div>
              <h2 className="font-headline text-headline-md text-light-on-surface">Snapshot Findings Comparison</h2>
              <p className="font-body text-body-sm text-light-on-surface-variant">
                Compare telemetry changes between two collected scans.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <select
                aria-label="Baseline snapshot"
                value={scanA.id}
                onChange={(e) => setCompareIds([e.target.value, scanB.id])}
                className="rounded border border-light-outline-variant bg-light-surface-container-lowest px-gutter-sm py-gutter-xs font-mono text-mono-sm text-light-on-surface"
              >
                {history.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.shortDate} — {s.system.hostname}
                  </option>
                ))}
              </select>
              <span className="font-label text-label-sm text-light-on-surface-variant">vs.</span>
              <select
                aria-label="Target snapshot"
                value={scanB.id}
                onChange={(e) => setCompareIds([scanA.id, e.target.value])}
                className="rounded border border-light-outline-variant bg-light-surface-container-lowest px-gutter-sm py-gutter-xs font-mono text-mono-sm text-light-on-surface"
              >
                {history.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.shortDate} — {s.system.hostname}
                  </option>
                ))}
              </select>
            </div>
          </header>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-gutter-md">
            <div className="bg-light-surface-container-low rounded p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Findings Delta</span>
              <span
                className={`font-headline text-headline-lg tabular-nums ${
                  alertDelta > 0 ? 'text-light-error' : alertDelta < 0 ? 'text-light-success' : 'text-light-on-surface'
                }`}
              >
                {alertDelta > 0 ? `+${alertDelta}` : alertDelta} leads
              </span>
              <span className="font-mono text-label-sm text-light-on-surface-variant">
                {evalA.totalActiveFindings} → {evalB.totalActiveFindings} active
              </span>
            </div>
            <div className="bg-light-surface-container-low rounded p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Process Count Delta</span>
              <span className="font-headline text-headline-lg tabular-nums text-light-on-surface">
                {procDelta > 0 ? `+${procDelta}` : procDelta} processes
              </span>
              <span className="font-mono text-label-sm text-light-on-surface-variant">
                {evalA.processStats.total} → {evalB.processStats.total} analyzed
              </span>
            </div>
            <div className="bg-light-surface-container-low rounded p-gutter-md flex flex-col gap-gutter-xs">
              <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Health Score Shift</span>
              <span className="font-headline text-headline-lg tabular-nums text-light-secondary">
                {evalA.healthScore}% → {evalB.healthScore}%
              </span>
              <span className="font-mono text-label-sm text-light-on-surface-variant">
                {evalB.healthScore >= evalA.healthScore ? 'Stable or improved' : 'Degraded posture'}
              </span>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
