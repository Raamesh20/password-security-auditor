import { useState } from 'react';
import { reasons, type View } from './model';
import type { Account, Audit } from './types';

export function Reasons({ account }: { account: Account }) {
  const list = reasons(account);
  return <span className="reasons">{list.length ? list.join(', ') : 'No action needed'}</span>;
}

export function Risk({ value }: { value: number }) {
  const level = value >= 70 ? 'high' : value >= 35 ? 'medium' : value > 0 ? 'low' : 'none';
  return <span className={`risk ${level}`}><span className="hide">Risk </span>{value}</span>;
}

interface FixListProps {
  view: View;
  audit: Audit;
  fixed: ReadonlySet<number>;
  onToggle: (id: number) => void;
  onMap: (id: number) => void;
}

const SHOWN = 8;

/** Keeps the audit's original order so rows do not jump while they are being ticked. */
export function FixList({ view, audit, fixed, onToggle, onMap }: FixListProps) {
  const [all, setAll] = useState(false);
  if (!audit.plan.length) return <p>Every account has a strong password of its own.</p>;
  const ids = all ? audit.plan : audit.plan.slice(0, SHOWN);
  return (
    <>
      <ol className="fixes">
        {ids.map((id) => {
          const account = view.byId.get(id)!;
          const done = fixed.has(id);
          return (
            <li key={id} className={done ? 'done' : ''}>
              <label>
                <input type="checkbox" checked={done} onChange={() => onToggle(id)} />
                <span>
                  <b>{account.name}</b>
                  {done ? <span className="reasons">Fixed</span> : <Reasons account={account} />}
                </span>
              </label>
              {account.reach > 0 && !done && (
                <button className="plain" onClick={() => onMap(id)}
                  aria-label={`Exposes ${account.reach}, show attack path for ${account.name}`}>
                  Exposes {account.reach}
                </button>
              )}
              <Risk value={account.risk} />
            </li>
          );
        })}
      </ol>
      {audit.plan.length > SHOWN && (
        <button className="plain" onClick={() => setAll(!all)}>
          {all ? 'Show fewer' : `Show all ${audit.plan.length}`}
        </button>
      )}
    </>
  );
}
