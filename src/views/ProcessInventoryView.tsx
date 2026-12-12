import { useMemo, useState } from 'react';
import { EvaluatedTelemetry, ProcessRecord } from '../types/telemetry';

interface ProcessInventoryViewProps {
  processes: ProcessRecord[];
  telemetry: EvaluatedTelemetry;
  onInspectProcess: (proc: ProcessRecord) => void;
}

type RiskFilter = 'all' | 'suspicious' | 'unsigned' | 'signed';
type SortField = 'pid' | 'name' | 'memoryMb' | 'cpuPercent';

export function ProcessInventoryView({
  processes,
  telemetry,
  onInspectProcess,
}: ProcessInventoryViewProps) {
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all');
  const [search, setSearch] = useState('');
  const [sortField, setSortField] = useState<SortField>('pid');
  const [sortAsc, setSortAsc] = useState(true);
  const [visibleLimit, setVisibleLimit] = useState(30);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = processes.filter((p) => {
      const isSusp = telemetry.processStats.suspiciousPids.has(p.pid);
      if (riskFilter === 'suspicious' && !isSusp) return false;
      if (riskFilter === 'unsigned' && (isSusp || p.signatureStatus === 'Valid')) return false;
      if (riskFilter === 'signed' && (isSusp || p.signatureStatus !== 'Valid')) return false;

      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        String(p.pid).includes(q) ||
        p.path.toLowerCase().includes(q) ||
        p.commandLine.toLowerCase().includes(q) ||
        p.signer.toLowerCase().includes(q)
      );
    });

    list.sort((a, b) => {
      // Default suspicious to top when viewing All sorted by PID ascending
      if (sortField === 'pid' && riskFilter === 'all' && !q) {
        const sa = telemetry.processStats.suspiciousPids.has(a.pid) ? 0 : 1;
        const sb = telemetry.processStats.suspiciousPids.has(b.pid) ? 0 : 1;
        if (sa !== sb) return sa - sb;
      }
      let cmp = 0;
      if (sortField === 'name') cmp = a.name.localeCompare(b.name);
      else cmp = a[sortField] - b[sortField];
      return sortAsc ? cmp : -cmp;
    });

    return list;
  }, [processes, telemetry, riskFilter, search, sortField, sortAsc]);

  const handleSort = (field: SortField) => {
    if (sortField === field) setSortAsc((prev) => !prev);
    else {
      setSortField(field);
      setSortAsc(field === 'name' || field === 'pid');
    }
  };

  const displayed = filtered.slice(0, visibleLimit);

  return (
    <div className="flex flex-col gap-gutter-md">
      {/* Filter & Search Bar */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md flex flex-wrap items-center justify-between gap-gutter-sm">
        <div className="flex flex-wrap items-center gap-1 p-1 rounded bg-light-surface-container-low border border-light-outline-variant">
          {(
            [
              { id: 'all', label: `All (${telemetry.processStats.total})` },
              { id: 'suspicious', label: `Suspicious (${telemetry.processStats.suspiciousChain})` },
              { id: 'unsigned', label: `Unsigned (${telemetry.processStats.unsignedReview})` },
              { id: 'signed', label: `Signed (${telemetry.processStats.signedExpected})` },
            ] as Array<{ id: RiskFilter; label: string }>
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setRiskFilter(tab.id);
                setVisibleLimit(30);
              }}
              className={`px-gutter-sm py-1 rounded-sm font-label text-label-sm whitespace-nowrap transition-colors duration-state-change cursor-pointer ${
                riskFilter === tab.id
                  ? 'bg-light-secondary text-light-on-secondary'
                  : 'text-light-on-surface-variant hover:text-light-on-surface'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative flex-1 min-w-[220px] max-w-md">
          <span
            className="material-symbols-outlined text-body-md text-light-on-surface-variant absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          >
            search
          </span>
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by process, PID, signer, or path..."
            className="w-full pl-9 pr-3 py-gutter-xs rounded border border-light-outline-variant bg-light-surface-container-lowest font-body text-body-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
          />
        </div>
      </section>

      {/* Inventory Table */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md overflow-hidden">
        <div className="w-full overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-light-surface-container-low border-b border-light-outline-variant">
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <button
                    type="button"
                    onClick={() => handleSort('pid')}
                    className="font-label text-label-sm uppercase text-light-on-surface-variant hover:text-light-on-surface cursor-pointer"
                  >
                    PID {sortField === 'pid' ? (sortAsc ? '↑' : '↓') : ''}
                  </button>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <button
                    type="button"
                    onClick={() => handleSort('name')}
                    className="font-label text-label-sm uppercase text-light-on-surface-variant hover:text-light-on-surface cursor-pointer"
                  >
                    Process Name {sortField === 'name' ? (sortAsc ? '↑' : '↓') : ''}
                  </button>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <span className="font-label text-label-sm uppercase text-light-on-surface-variant">
                    Executable Path
                  </span>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Signature</span>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm text-right">
                  <button
                    type="button"
                    onClick={() => handleSort('memoryMb')}
                    className="font-label text-label-sm uppercase text-light-on-surface-variant hover:text-light-on-surface cursor-pointer"
                  >
                    Memory {sortField === 'memoryMb' ? (sortAsc ? '↑' : '↓') : ''}
                  </button>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm text-right">
                  <button
                    type="button"
                    onClick={() => handleSort('cpuPercent')}
                    className="font-label text-label-sm uppercase text-light-on-surface-variant hover:text-light-on-surface cursor-pointer"
                  >
                    CPU {sortField === 'cpuPercent' ? (sortAsc ? '↑' : '↓') : ''}
                  </button>
                </th>
                <th scope="col" className="px-gutter-md py-gutter-sm">
                  <span className="font-label text-label-sm uppercase text-light-on-surface-variant">Posture</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-light-outline-variant">
              {displayed.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-gutter-lg py-gutter-xl text-center text-light-on-surface-variant font-body text-body-sm">
                    No processes match the current filter criteria.
                  </td>
                </tr>
              ) : (
                displayed.map((proc) => {
                  const isSusp = telemetry.processStats.suspiciousPids.has(proc.pid);
                  return (
                    <tr
                      key={proc.pid}
                      onClick={() => onInspectProcess(proc)}
                      className={`hover:bg-light-surface-container-low transition-colors duration-state-change cursor-pointer ${
                        isSusp ? 'bg-light-error-container/20' : ''
                      }`}
                    >
                      <td className="px-gutter-md py-gutter-sm font-mono text-mono-sm tabular-nums text-light-on-surface whitespace-nowrap">
                        {proc.pid}
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <div className="flex flex-col">
                          <span className="font-mono text-mono-sm font-semibold text-light-on-surface">
                            {proc.name}
                          </span>
                          <span className="font-mono text-label-sm text-light-on-surface-variant">
                            PPID {proc.ppid} · {proc.username}
                          </span>
                        </div>
                      </td>
                      <td className="px-gutter-md py-gutter-sm max-w-xs">
                        <span className="font-mono text-mono-sm text-light-on-surface-variant block truncate" title={proc.path}>
                          {proc.path}
                        </span>
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        <span
                          className={`font-body text-body-sm ${
                            proc.signatureStatus === 'Valid' ? 'text-light-success' : 'text-light-warning'
                          }`}
                        >
                          {proc.signatureStatus}
                        </span>
                      </td>
                      <td className="px-gutter-md py-gutter-sm text-right font-mono text-mono-sm tabular-nums text-light-on-surface whitespace-nowrap">
                        {proc.memoryMb} MB
                      </td>
                      <td className="px-gutter-md py-gutter-sm text-right font-mono text-mono-sm tabular-nums text-light-on-surface whitespace-nowrap">
                        {proc.cpuPercent.toFixed(1)}%
                      </td>
                      <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                        {isSusp ? (
                          <span className="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm bg-light-error-container text-light-on-error-container font-label text-label-sm">
                            Suspicious
                          </span>
                        ) : proc.signatureStatus !== 'Valid' ? (
                          <span className="inline-flex items-center px-gutter-sm py-gutter-xs rounded-sm bg-light-warning-container text-light-on-warning-container font-label text-label-sm">
                            Review
                          </span>
                        ) : (
                          <span className="font-body text-body-sm text-light-success">Expected</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {filtered.length > displayed.length && (
          <div className="px-gutter-lg py-gutter-md border-t border-light-outline-variant flex items-center justify-between bg-light-surface-container-low/40">
            <span className="font-body text-body-sm text-light-on-surface-variant tabular-nums">
              Showing {displayed.length} of {filtered.length} matching processes
            </span>
            <button
              type="button"
              onClick={() => setVisibleLimit((prev) => prev + 40)}
              className="px-gutter-md py-gutter-xs rounded border border-light-outline-variant bg-light-surface-container-lowest text-light-on-surface hover:bg-light-surface-container-low font-label text-label-sm cursor-pointer"
            >
              Load More Processes
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
