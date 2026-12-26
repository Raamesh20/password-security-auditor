import { useState } from 'react';
import { Reasons, Risk } from '../components';
import type { View } from '../model';

interface Props {
  view: View;
  fixed: ReadonlySet<number>;
  onToggle: (id: number) => void;
  onMap: (id: number) => void;
}

export function Accounts({ view, fixed, onToggle, onMap }: Props) {
  const [query, setQuery] = useState('');
  const [onlyRisky, setOnlyRisky] = useState(false);
  const text = query.trim().toLowerCase();
  const rows = view.accounts
    .filter((a) => !onlyRisky || a.risk > 0)
    .filter((a) => `${a.name} ${a.host} ${a.username}`.toLowerCase().includes(text))
    .sort((a, b) => b.risk - a.risk || a.name.localeCompare(b.name));

  return (
    <>
      <h1>Accounts</h1>
      <div className="filters">
        <label className="field">
          Search
          <input type="search" value={query} onChange={(event) => setQuery(event.target.value)} />
        </label>
        <label className="tick">
          <input type="checkbox" checked={onlyRisky} onChange={(e) => setOnlyRisky(e.target.checked)} />
          <span>Only accounts that need action</span>
        </label>
      </div>
      <div className="scroll" tabIndex={0} role="region" aria-label="Accounts table">
        <table>
          <thead>
            <tr>
              <th>Account</th><th>Type</th><th>Findings</th><th>Exposes</th><th>Risk</th><th>Fixed</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((account) => (
              <tr key={account.id}>
                <td><b>{account.name}</b><small>{account.username}</small></td>
                <td>{account.category_label}</td>
                <td><Reasons account={account} /></td>
                <td>
                  {account.reach > 0 ? (
                    <button className="plain" onClick={() => onMap(account.id)}
                      aria-label={`${account.reach}, show attack path for ${account.name}`}>
                      {account.reach}
                    </button>
                  ) : 0}
                </td>
                <td><Risk value={account.risk} /></td>
                <td>
                  <input type="checkbox" checked={fixed.has(account.id)}
                    aria-label={`Mark ${account.name} as fixed`} onChange={() => onToggle(account.id)} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && <p>No accounts match.</p>}
      </div>
    </>
  );
}
