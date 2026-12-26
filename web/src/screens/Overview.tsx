import { DownloadSimple } from '@phosphor-icons/react';
import { useState } from 'react';
import { saveHtml } from '../api';
import { FixList } from '../components';
import { widestLeak, type View } from '../model';
import type { Audit } from '../types';

interface Props {
  audit: Audit;
  view: View;
  fixed: ReadonlySet<number>;
  isSample: boolean;
  onToggle: (id: number) => void;
  onMap: (id: number) => void;
  onReport: () => Promise<string>;
  onClose: () => void;
}

export function Overview({ audit, view, fixed, isSample, onToggle, onMap, onReport, onClose }: Props) {
  const [error, setError] = useState('');
  const worst = widestLeak(view);
  const unchecked = audit.summary.breach_unknown + audit.summary.breach_skipped;
  const gained = view.health - audit.health;
  const count = (test: (account: View['accounts'][number]) => boolean) => view.accounts.filter(test).length;
  const facts: [number, string][] = [
    [count((a) => a.breach === 'found'), 'use a leaked password'],
    [count((a) => a.reused), 'share a password'],
    [count((a) => a.similar), 'use a variation of another'],
    [count((a) => a.band === 'very_weak' || a.band === 'weak'), 'are easy to guess but not leaked'],
  ];

  const download = async () => {
    setError('');
    try {
      saveHtml(await onReport(), 'password-audit-report.html');
    } catch (problem) {
      setError(problem instanceof Error ? problem.message : 'The report could not be created.');
    }
  };

  return (
    <>
      <section className="health">
        <div className="figure">
          <p className="number" aria-live="polite">{view.health}<span>/100</span></p>
          <div className="track" role="img" aria-label={`Health score ${view.health} out of 100`}>
            <i style={{ width: `${audit.health}%` }} className="before" />
            <i style={{ width: `${view.health}%` }} />
          </div>
          <p>
            Password health
            {gained > 0 && <b className="gain"> up {gained} with your fixes</b>}
          </p>
        </div>
        <div className="headline">
          <h1>
            {!worst || worst.reach === 0
              ? 'No weak account can expose another one.'
              : <>If {worst.name} leaks, {worst.reach} more {worst.reach === 1 ? 'account falls' : 'accounts fall'}.</>}
          </h1>
          <div className="actions">
            {worst && worst.reach > 0 && (
              <button className="primary" onClick={() => onMap(worst.id)}>See the attack path</button>
            )}
            <button onClick={() => void download()}>
              <DownloadSimple size={18} aria-hidden /> Download report
            </button>
            <button className="plain" onClick={onClose} hidden={import.meta.env.MODE === 'demo'}>
              Close {isSample ? 'sample' : 'file'}
            </button>
          </div>
          <p className="error" role="alert">{error}</p>
        </div>
      </section>

      {unchecked > 0 && (
        <p className="warning">
          {unchecked} accounts were not checked for leaks, so their risk may be higher than shown.
        </p>
      )}

      <div className="split">
        <section>
          <h2>Fix these first</h2>
          <p className="sub">Change the password on the site, then tick it here to see what improves.</p>
          <FixList view={view} audit={audit} fixed={fixed} onToggle={onToggle} onMap={onMap} />
        </section>
        <aside>
          <h2>Out of {audit.summary.total} accounts</h2>
          <dl className="facts">
            {facts.map(([value, label]) => (
              <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
            ))}
          </dl>
          <p className="note">
            Risk weights are judgement calls, with email and money counted more heavily. A password
            missing from the leak list is not proven safe.
          </p>
        </aside>
      </div>
    </>
  );
}
