import React, { useState } from 'react';
import { AllowBlockEntry } from '../types/telemetry';

interface AllowBlockViewProps {
  entries: AllowBlockEntry[];
  onAddEntry: (
    listType: 'Allowlist' | 'Blocklist',
    indicatorType: 'Path' | 'SHA-256 Hash' | 'Signer' | 'Process Name',
    value: string,
    reason: string
  ) => void;
  onRemoveEntry: (id: string) => void;
}

export function AllowBlockView({ entries, onAddEntry, onRemoveEntry }: AllowBlockViewProps) {
  const [filterList, setFilterList] = useState<'All' | 'Allowlist' | 'Blocklist'>('All');
  const [listType, setListType] = useState<'Allowlist' | 'Blocklist'>('Allowlist');
  const [indicatorType, setIndicatorType] = useState<'Path' | 'SHA-256 Hash' | 'Signer' | 'Process Name'>('Path');
  const [value, setValue] = useState('');
  const [reason, setReason] = useState('');
  const [formError, setFormError] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!value.trim() || !reason.trim()) {
      setFormError('Indicator value and analyst justification are required.');
      return;
    }
    setFormError('');
    onAddEntry(listType, indicatorType, value.trim(), reason.trim());
    setValue('');
    setReason('');
  };

  const visible = entries.filter((e) => filterList === 'All' || e.listType === filterList);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-gutter-lg items-start">
      {/* Add Policy Entry Form */}
      <section className="xl:col-span-4 bg-light-surface-container-lowest border border-light-outline-variant rounded-md p-gutter-lg flex flex-col gap-gutter-md">
        <header>
          <h2 className="font-headline text-headline-md text-light-on-surface">Add Policy Indicator</h2>
          <p className="font-body text-body-sm text-light-on-surface-variant">
            Allowlisted paths/hashes suppress matching leads immediately; blocklisted indicators raise Critical alerts.
          </p>
        </header>

        <form onSubmit={handleSubmit} className="flex flex-col gap-gutter-sm">
          <div className="flex flex-col gap-gutter-xs">
            <label className="font-label text-label-sm uppercase text-light-on-surface-variant">Policy Scope</label>
            <div className="grid grid-cols-2 gap-gutter-xs">
              {(['Allowlist', 'Blocklist'] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => setListType(t)}
                  className={`py-gutter-xs rounded border font-label text-label-sm cursor-pointer transition-colors duration-state-change ${
                    listType === t
                      ? t === 'Allowlist'
                        ? 'bg-light-success text-light-on-success border-light-success'
                        : 'bg-light-error text-light-on-error border-light-error'
                      : 'bg-light-surface-container-lowest text-light-on-surface border-light-outline-variant'
                  }`}
                >
                  {t}
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-gutter-xs">
            <label htmlFor="indicator-type" className="font-label text-label-sm uppercase text-light-on-surface-variant">
              Indicator Type
            </label>
            <select
              id="indicator-type"
              value={indicatorType}
              onChange={(e) => setIndicatorType(e.target.value as AllowBlockEntry['indicatorType'])}
              className="rounded border border-light-outline-variant bg-light-surface-container-lowest px-gutter-sm py-gutter-xs font-body text-body-sm text-light-on-surface"
            >
              <option value="Path">Executable Path</option>
              <option value="SHA-256 Hash">SHA-256 Hash</option>
              <option value="Signer">Authenticode Signer</option>
              <option value="Process Name">Process Name</option>
            </select>
          </div>

          <div className="flex flex-col gap-gutter-xs">
            <label htmlFor="indicator-value" className="font-label text-label-sm uppercase text-light-on-surface-variant">
              Indicator Value
            </label>
            <input
              id="indicator-value"
              type="text"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={
                indicatorType === 'Path'
                  ? 'C:\\Program Files\\Vendor\\app.exe'
                  : indicatorType === 'SHA-256 Hash'
                  ? '64-character hex SHA-256 digest'
                  : indicatorType === 'Signer'
                  ? 'Publisher Certificate Name'
                  : 'utility.exe'
              }
              className="rounded border border-light-outline-variant bg-light-surface-container-lowest px-gutter-sm py-gutter-xs font-mono text-mono-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
            />
          </div>

          <div className="flex flex-col gap-gutter-xs">
            <label htmlFor="indicator-reason" className="font-label text-label-sm uppercase text-light-on-surface-variant">
              Justification / Ticket Ref
            </label>
            <textarea
              id="indicator-reason"
              rows={2}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Explain why this artifact is trusted or blocked..."
              className="rounded border border-light-outline-variant bg-light-surface-container-lowest px-gutter-sm py-gutter-xs font-body text-body-sm text-light-on-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-secondary"
            />
          </div>

          {formError && <p className="font-body text-body-sm text-light-error">{formError}</p>}

          <button
            type="submit"
            className="mt-gutter-xs px-gutter-md py-gutter-sm rounded bg-light-secondary text-light-on-secondary hover:bg-light-primary font-label text-label-lg cursor-pointer transition-colors duration-state-change"
          >
            Save to {listType}
          </button>
        </form>
      </section>

      {/* Policy Table */}
      <section className="xl:col-span-8 bg-light-surface-container-lowest border border-light-outline-variant rounded-md overflow-hidden">
        <header className="px-gutter-lg py-gutter-md border-b border-light-outline-variant flex flex-wrap items-center justify-between gap-gutter-sm">
          <div>
            <h2 className="font-headline text-headline-md text-light-on-surface">
              Active Policy Indicators ({visible.length})
            </h2>
            <p className="font-body text-body-sm text-light-on-surface-variant">
              Applied live during SentinelView telemetry correlation.
            </p>
          </div>
          <div className="flex items-center gap-1 p-1 rounded bg-light-surface-container-low border border-light-outline-variant">
            {(['All', 'Allowlist', 'Blocklist'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilterList(tab)}
                className={`px-gutter-sm py-1 rounded-sm font-label text-label-sm cursor-pointer ${
                  filterList === tab
                    ? 'bg-light-secondary text-light-on-secondary'
                    : 'text-light-on-surface-variant hover:text-light-on-surface'
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
        </header>

        <div className="w-full overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-light-surface-container-low border-b border-light-outline-variant">
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  List
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Type
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant">
                  Indicator &amp; Reason
                </th>
                <th className="px-gutter-md py-gutter-sm font-label text-label-sm uppercase text-light-on-surface-variant text-right">
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-light-outline-variant">
              {visible.map((entry) => (
                <tr key={entry.id} className="hover:bg-light-surface-container-low">
                  <td className="px-gutter-md py-gutter-sm whitespace-nowrap">
                    <span
                      className={`inline-flex items-center px-gutter-sm py-0.5 rounded-sm font-label text-label-sm ${
                        entry.listType === 'Allowlist'
                          ? 'bg-light-success-container text-light-on-success-container'
                          : 'bg-light-error-container text-light-on-error-container'
                      }`}
                    >
                      {entry.listType}
                    </span>
                  </td>
                  <td className="px-gutter-md py-gutter-sm whitespace-nowrap font-body text-body-sm text-light-on-surface">
                    {entry.indicatorType}
                  </td>
                  <td className="px-gutter-md py-gutter-sm">
                    <code className="font-mono text-mono-sm text-light-on-surface break-all block">{entry.value}</code>
                    <span className="font-body text-label-sm text-light-on-surface-variant block mt-0.5">
                      {entry.reason} · Added by {entry.addedBy}
                    </span>
                  </td>
                  <td className="px-gutter-md py-gutter-sm text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onRemoveEntry(entry.id)}
                      className="font-label text-label-sm text-light-error hover:underline cursor-pointer"
                    >
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
