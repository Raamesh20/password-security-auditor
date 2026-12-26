import { useMemo } from 'react';
import { radialLayout } from '../layout';
import { reach, widestLeak, type View } from '../model';
import type { Via } from '../types';

interface Props {
  view: View;
  origin: number | null;
  onOrigin: (id: number) => void;
  fixed: ReadonlySet<number>;
  onToggle: (id: number) => void;
}

const HOW: Record<Via, string> = {
  same: 'Same password',
  similar: 'Similar password',
  reset: 'Password reset by email',
};
const DASH: Record<Via, string | undefined> = { same: undefined, similar: '7 6', reset: '1.5 6' };
const LABEL_LIMIT = 40;
const DRAW_LIMIT = 300;

export function AttackMap({ view, origin, onOrigin, fixed, onToggle }: Props) {
  const start = origin ?? (widestLeak(view) ?? view.accounts[0]!).id;
  const source = view.byId.get(start)!;
  const steps = useMemo(() => reach(start, view.links), [start, view.links]);
  const drawn = steps.slice(0, DRAW_LIMIT);
  const depth = Math.max(1, ...drawn.map((step) => step.depth));
  const ring = 290 / depth;
  const points = useMemo(() => radialLayout(start, steps.slice(0, DRAW_LIMIT), ring), [start, steps, ring]);
  const showLabels = drawn.length <= LABEL_LIMIT;
  const toggle = (id: number) => {
    onOrigin(start); // stay on this leak, so the change is visible
    onToggle(id);
  };
  const inbox = steps.find((step) => step.via === 'reset')?.from;

  return (
    <>
      <div className="maphead">
        <h1>
          {steps.length
            ? <>{source.name} leaks. {steps.length} more {steps.length === 1 ? 'falls' : 'fall'}.</>
            : <>{source.name} leaks. Nothing else falls.</>}
        </h1>
        <label className="field">
          Leak starts at
          <select value={start} onChange={(event) => onOrigin(Number(event.target.value))}>
            {[...view.accounts]
              .sort((a, b) => b.reach - a.reach || a.name.localeCompare(b.name))
              .map((a) => <option key={a.id} value={a.id}>{a.name} ({a.reach})</option>)}
          </select>
        </label>
      </div>

      <div className="map">
        <svg viewBox="-460 -390 920 780" role="img"
          aria-label={`Attack map from ${source.name}. The steps are listed next to it.`}>
          {Array.from({ length: depth }, (_, i) => (
            <circle key={i} r={ring * (i + 1)} className="ring" />
          ))}
          <g key={`${start}-${steps.length}`}>
            {drawn.map((step) => {
              const from = points.get(step.from)!;
              const to = points.get(step.account)!;
              return (
                <line key={step.account} x1={from.x} y1={from.y} x2={to.x} y2={to.y}
                  className={`link ${step.via}`} strokeDasharray={DASH[step.via]}
                  style={{ animationDelay: `${(step.depth - 1) * 350}ms` }} />
              );
            })}
            {drawn.map((step) => {
              const point = points.get(step.account)!;
              const account = view.byId.get(step.account)!;
              const side = Math.cos(point.angle);
              const right = side > 0.08;
              const left = side < -0.08;
              // Near the top and bottom, lift the label clear of its neighbour's.
              const steep = Math.abs(side) < 0.35;
              const below = Math.sin(point.angle) > 0;
              return (
                <g key={step.account} className="node" transform={`translate(${point.x} ${point.y})`}
                  onClick={() => onOrigin(step.account)}>
                  <g className="pop" style={{ animationDelay: `${step.depth * 350 - 150}ms` }}>
                    <title>{`${account.name}: ${HOW[step.via]}`}</title>
                    <circle r="16" fill="transparent" />
                    <circle r={showLabels ? 9 : 5} className={step.via} />
                    {showLabels && (
                      <text x={(right ? 1 : left ? -1 : 0) * (steep ? 8 : 16)}
                        y={steep ? (below ? 26 : -15) : 5}
                        textAnchor={right ? 'start' : left ? 'end' : 'middle'}>
                        {account.name}
                      </text>
                    )}
                  </g>
                </g>
              );
            })}
          </g>
          <circle r="20" className="source" />
          <text y="42" textAnchor="middle" className="sourcename">{source.name}</text>
        </svg>

        <div className="path">
          <ul className="legend">
            {(Object.keys(HOW) as Via[]).map((via) => (
              <li key={via}>
                <svg width="30" height="8" aria-hidden>
                  <line x1="1" y1="4" x2="29" y2="4" className={`link still ${via}`} strokeDasharray={DASH[via]} />
                </svg>
                {HOW[via]}
              </li>
            ))}
          </ul>
          {steps.length ? (
            <ol className="steps">
              {steps.map((step) => (
                <li key={step.account}>
                  <b>{view.byId.get(step.account)!.name}</b>
                  <small>{HOW[step.via]}, from {view.byId.get(step.from)!.name}</small>
                </li>
              ))}
            </ol>
          ) : (
            <p>No other account shares this password, uses a close variation, or resets through it.</p>
          )}
          {steps.length > 0 && inbox !== undefined && inbox !== start && !fixed.has(inbox) ? (
            <button className="primary" onClick={() => toggle(inbox)}>
              See what changes if I fix {view.byId.get(inbox)!.name}
            </button>
          ) : (steps.length > 0 || fixed.has(start)) && (
            <button className="primary" onClick={() => toggle(start)}>
              {fixed.has(start) ? `Undo fix for ${source.name}` : `See what changes if I fix ${source.name}`}
            </button>
          )}
          {drawn.length < steps.length && <p>The map shows the first {DRAW_LIMIT} accounts.</p>}
        </div>
      </div>
      <p className="note">
        This shows what could happen. It assumes no second factor and no alerts, so accounts with
        two-step sign-in are safer than they look here.
      </p>
    </>
  );
}
