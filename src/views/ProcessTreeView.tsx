import { useMemo, useState } from 'react';
import { EvaluatedTelemetry, ProcessRecord } from '../types/telemetry';
import { getSeverityClasses } from '../utils/formatters';

interface ProcessTreeViewProps {
  processes: ProcessRecord[];
  telemetry: EvaluatedTelemetry;
  focusedPid: number | null;
  onInspectProcess: (proc: ProcessRecord) => void;
}

interface TreeNode {
  process: ProcessRecord;
  children: TreeNode[];
  isSuspicious: boolean;
  hasSuspiciousDescendant: boolean;
}

export function ProcessTreeView({
  processes,
  telemetry,
  focusedPid,
  onInspectProcess,
}: ProcessTreeViewProps) {
  const [suspiciousOnly, setSuspiciousOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [collapsedPids, setCollapsedPids] = useState<Set<number>>(new Set());

  const { roots, alertsByPid } = useMemo(() => {
    const mapByPid = new Map<number, ProcessRecord>();
    processes.forEach((p) => mapByPid.set(p.pid, p));

    const childrenMap = new Map<number, ProcessRecord[]>();
    const rootProcs: ProcessRecord[] = [];

    processes.forEach((p) => {
      if (p.ppid === 0 || p.ppid === p.pid || !mapByPid.has(p.ppid)) {
        rootProcs.push(p);
      } else {
        const list = childrenMap.get(p.ppid) ?? [];
        list.push(p);
        childrenMap.set(p.ppid, list);
      }
    });

    const aMap = new Map<number, typeof telemetry.alerts>();
    telemetry.alerts.forEach((al) => {
      if (al.targetPid !== undefined) {
        const list = aMap.get(al.targetPid) ?? [];
        list.push(al);
        aMap.set(al.targetPid, list);
      }
    });

    const buildNode = (proc: ProcessRecord, visited: Set<number>): TreeNode => {
      visited.add(proc.pid);
      const kids = (childrenMap.get(proc.pid) ?? [])
        .filter((c) => !visited.has(c.pid))
        .map((c) => buildNode(c, new Set(visited)));

      // Put suspicious branches first for analyst visibility
      kids.sort((a, b) => {
        const scoreA = (a.isSuspicious ? 2 : 0) + (a.hasSuspiciousDescendant ? 1 : 0);
        const scoreB = (b.isSuspicious ? 2 : 0) + (b.hasSuspiciousDescendant ? 1 : 0);
        if (scoreA !== scoreB) return scoreB - scoreA;
        return a.process.pid - b.process.pid;
      });

      const isSuspicious = telemetry.processStats.suspiciousPids.has(proc.pid);
      const hasSuspiciousDescendant = kids.some((k) => k.isSuspicious || k.hasSuspiciousDescendant);

      return {
        process: proc,
        children: kids,
        isSuspicious,
        hasSuspiciousDescendant,
      };
    };

    const builtRoots = rootProcs.map((r) => buildNode(r, new Set()));
    return { roots: builtRoots, alertsByPid: aMap };
  }, [processes, telemetry]);

  const toggleCollapse = (pid: number) => {
    setCollapsedPids((prev) => {
      const next = new Set(prev);
      if (next.has(pid)) next.delete(pid);
      else next.add(pid);
      return next;
    });
  };

  const expandAll = () => setCollapsedPids(new Set());
  const collapseHighFanout = () => {
    const next = new Set<number>();
    processes.forEach((p) => {
      if (p.name.toLowerCase() === 'services.exe' || p.name.toLowerCase() === 'msedge.exe') {
        next.add(p.pid);
      }
    });
    setCollapsedPids(next);
  };

  const lowerQuery = searchQuery.trim().toLowerCase();

  const nodeMatchesFilter = (node: TreeNode): boolean => {
    if (suspiciousOnly && !node.isSuspicious && !node.hasSuspiciousDescendant) {
      return false;
    }
    if (!lowerQuery) return true;
    const selfMatch =
      node.process.name.toLowerCase().includes(lowerQuery) ||
      String(node.process.pid).includes(lowerQuery) ||
      node.process.commandLine.toLowerCase().includes(lowerQuery);
    if (selfMatch) return true;
    return node.children.some(nodeMatchesFilter);
  };

  const renderNode = (node: TreeNode, depth: number) => {
    if (!nodeMatchesFilter(node)) return null;
    const isCollapsed = collapsedPids.has(node.process.pid);
    const hasKids = node.children.length > 0;
    const nodeAlerts = alertsByPid.get(node.process.pid) ?? [];
    const isFocused = focusedPid === node.process.pid;
    const topAlert = nodeAlerts[0];

    return (
      <div key={node.process.pid} className="flex flex-col">
        <div
          style={{ paddingLeft: `${Math.min(depth, 7) * 20 + 12}px` }}
          className={`flex flex-wrap items-center justify-between gap-gutter-sm pr-gutter-md py-gutter-xs border-b border-light-outline-variant/60 transition-colors duration-state-change ${
            isFocused
              ? 'bg-light-surface-container'
              : node.isSuspicious
              ? 'bg-light-error-container/30 hover:bg-light-error-container/50'
              : 'hover:bg-light-surface-container-low'
          }`}
        >
          <div className="flex items-center gap-gutter-xs min-w-0 flex-1">
            {hasKids ? (
              <button
                type="button"
                aria-label={isCollapsed ? `Expand ${node.process.name}` : `Collapse ${node.process.name}`}
                onClick={() => toggleCollapse(node.process.pid)}
                className="w-6 h-6 inline-flex items-center justify-center rounded hover:bg-light-surface-container text-light-on-surface-variant cursor-pointer shrink-0"
              >
                <span className="material-symbols-outlined text-body-md" aria-hidden="true">
                  {isCollapsed ? 'chevron_right' : 'expand_more'}
                </span>
              </button>
            ) : (
              <span className="w-6 h-6 inline-flex items-center justify-center text-light-outline shrink-0">
                <span className="w-1.5 h-1.5 rounded-full bg-light-outline-variant" />
              </span>
            )}

            <button
              type="button"
              onClick={() => onInspectProcess(node.process)}
              className="flex flex-wrap items-center gap-gutter-sm text-left min-w-0 flex-1 cursor-pointer"
            >
              <span className="font-mono text-mono-md text-light-on-surface font-semibold">
                {node.process.name}
              </span>
              <span className="font-mono text-mono-sm tabular-nums text-light-on-surface-variant">
                PID {node.process.pid}
              </span>
              <span className="font-body text-body-sm text-light-on-surface-variant truncate max-w-md hidden xl:inline">
                {node.process.path}
              </span>
              {topAlert && (
                <span
                  className={`inline-flex items-center px-gutter-sm py-0.5 rounded-sm font-label text-label-sm ${
                    getSeverityClasses(topAlert.severity).badge
                  }`}
                >
                  {topAlert.ruleId} · {topAlert.severity}
                </span>
              )}
              {!topAlert && node.process.signatureStatus !== 'Valid' && (
                <span className="font-label text-label-sm text-light-warning">Unsigned</span>
              )}
            </button>
          </div>

          <div className="flex items-center gap-gutter-md shrink-0">
            <span className="font-mono text-mono-sm text-light-on-surface-variant hidden md:inline">
              {node.process.username}
            </span>
            <span className="font-mono text-mono-sm tabular-nums text-light-on-surface-variant w-16 text-right">
              {node.process.memoryMb} MB
            </span>
            <button
              type="button"
              onClick={() => onInspectProcess(node.process)}
              className="font-label text-label-sm text-light-secondary hover:underline cursor-pointer"
            >
              Inspect
            </button>
          </div>
        </div>

        {!isCollapsed && hasKids && (
          <div className="flex flex-col">{node.children.map((child) => renderNode(child, depth + 1))}</div>
        )}
      </div>
    );
  };

  return (
    <div className="flex flex-col gap-gutter-md">
      {/* Toolbar */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-md flex flex-wrap items-center justify-between gap-gutter-sm">
        <div className="flex flex-wrap items-center gap-gutter-sm flex-1 min-w-[240px]">
          <div className="relative flex-1 max-w-md">
            <span
              className="material-symbols-outlined text-body-md text-light-on-surface-variant absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            >
              search
            </span>
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search process name, PID, or command line..."
              className="w-full pl-9 pr-3 py-gutter-xs rounded border border-light-outline-variant bg-light-surface-container-lowest font-body text-body-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
            />
          </div>

          <div className="flex items-center gap-1 p-1 rounded bg-light-surface-container-low border border-light-outline-variant">
            <button
              type="button"
              onClick={() => setSuspiciousOnly(false)}
              className={`px-gutter-sm py-1 rounded-sm font-label text-label-sm transition-colors duration-state-change cursor-pointer ${
                !suspiciousOnly
                  ? 'bg-light-surface-container-lowest text-light-on-surface shadow-xs'
                  : 'text-light-on-surface-variant hover:text-light-on-surface'
              }`}
            >
              Full Tree ({processes.length})
            </button>
            <button
              type="button"
              onClick={() => setSuspiciousOnly(true)}
              className={`px-gutter-sm py-1 rounded-sm font-label text-label-sm transition-colors duration-state-change cursor-pointer ${
                suspiciousOnly
                  ? 'bg-light-error text-light-on-error'
                  : 'text-light-on-surface-variant hover:text-light-on-surface'
              }`}
            >
              Suspicious Chains ({telemetry.processStats.suspiciousChain})
            </button>
          </div>
        </div>

        <div className="flex items-center gap-gutter-sm shrink-0">
          <button
            type="button"
            onClick={expandAll}
            className="px-gutter-sm py-gutter-xs rounded border border-light-outline-variant text-light-on-surface hover:bg-light-surface-container-low font-label text-label-sm cursor-pointer"
          >
            Expand All
          </button>
          <button
            type="button"
            onClick={collapseHighFanout}
            className="px-gutter-sm py-gutter-xs rounded border border-light-outline-variant text-light-on-surface hover:bg-light-surface-container-low font-label text-label-sm cursor-pointer"
          >
            Collapse Noise Branches
          </button>
        </div>
      </section>

      {/* Tree Container */}
      <section className="bg-light-surface-container-lowest border border-light-outline-variant rounded-md overflow-hidden">
        <header className="px-gutter-md py-gutter-sm bg-light-surface-container-low border-b border-light-outline-variant flex items-center justify-between">
          <span className="font-label text-label-sm uppercase text-light-on-surface-variant">
            Parent → Child Process Hierarchy (Click Any Row for Forensic Evidence)
          </span>
          <span className="font-mono text-mono-sm tabular-nums text-light-on-surface-variant">
            {telemetry.processStats.suspiciousChain} flagged nodes
          </span>
        </header>
        <div className="max-h-[680px] overflow-y-auto">
          {roots.map((r) => renderNode(r, 0))}
        </div>
      </section>
    </div>
  );
}
