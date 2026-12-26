/**
 * Recalculates the audit when accounts are marked as fixed.
 *
 * This mirrors paths.py and risk.py so ticking a fix is instant and no password
 * has to be sent again. model.test.ts checks both give the same answers.
 */
import type { Account, Audit, Links, Via } from './types';

export interface Step {
  account: number;
  from: number;
  via: Via;
  depth: number;
}

export function withoutFixed(links: Links, fixed: ReadonlySet<number>): Links {
  const keep = (groups: number[][]) =>
    groups.map((group) => group.filter((id) => !fixed.has(id))).filter((group) => group.length > 1);
  return { same: keep(links.same), similar: keep(links.similar), resets: links.resets };
}

export function reach(start: number, links: Links): Step[] {
  const membership = new Map<number, { via: Via; group: number[] }[]>();
  for (const via of ['same', 'similar'] as const) {
    for (const group of links[via]) {
      const shared = { via, group };
      for (const id of group) membership.set(id, [...(membership.get(id) ?? []), shared]);
    }
  }
  const resets = new Map(links.resets.map((item) => [item.inbox, item.accounts]));
  const depth = new Map([[start, 0]]);
  const used = new Set<object>();
  const steps: Step[] = [];
  const queue = [start];
  for (let current = queue.shift(); current !== undefined; current = queue.shift()) {
    const next: [number, Via][] = [];
    for (const shared of membership.get(current) ?? []) {
      if (used.has(shared)) continue;
      used.add(shared);
      for (const id of shared.group) next.push([id, shared.via]);
    }
    for (const id of resets.get(current) ?? []) next.push([id, 'reset']);
    for (const [id, via] of next) {
      if (depth.has(id)) continue;
      const level = (depth.get(current) ?? 0) + 1;
      depth.set(id, level);
      steps.push({ account: id, from: current, via, depth: level });
      queue.push(id);
    }
  }
  return steps;
}

export interface View {
  health: number;
  accounts: Account[];
  byId: Map<number, Account>;
  plan: Account[];
  links: Links;
}

/**
 * The account needing action whose leak spreads furthest. Between equals, the least important one:
 * a small shop reaching a bank is the risk people do not expect.
 */
export function widestLeak(view: View): Account | undefined {
  const order = ['other', 'shopping', 'social', 'work', 'money', 'email'];
  return [...view.plan].sort(
    (a, b) => b.reach - a.reach || order.indexOf(a.category) - order.indexOf(b.category) || a.id - b.id,
  )[0];
}

export function applyFixes(audit: Audit, fixed: ReadonlySet<number>): View {
  const { model } = audit;
  const links = withoutFixed(audit.links, fixed);
  const reused = new Set(links.same.flat());
  const similar = new Set(links.similar.flat());

  const accounts = audit.accounts.map((account): Account => {
    const isFixed = fixed.has(account.id);
    const next: Account = {
      ...account,
      reused: reused.has(account.id),
      similar: similar.has(account.id),
      reach: reach(account.id, links).length,
      ...(isFixed && {
        breach: 'not_found',
        breach_count: 0,
        band: 'very_strong',
        band_label: 'Very strong',
        score: 100,
      }),
    };
    let points = model.band[next.band];
    if (next.breach === 'found') points += model.leaked;
    if (next.reused) points += model.reused;
    if (next.similar) points += model.similar;
    if (points > 0) points += Math.min(model.reach_max, next.reach * model.reach_each);
    next.risk = Math.min(100, Math.floor(points * model.category[next.category] + 0.5));
    return next;
  });

  const weight = accounts.reduce((sum, a) => sum + model.category[a.category], 0);
  const lost = accounts.reduce((sum, a) => sum + a.risk * model.category[a.category], 0);
  return {
    health: weight ? Math.floor(100 - lost / weight + 0.5) : 100,
    accounts,
    byId: new Map(accounts.map((a) => [a.id, a])),
    plan: accounts
      .filter((a) => a.risk > 0)
      .sort((a, b) => b.risk - a.risk || b.reach - a.reach || a.id - b.id),
    links,
  };
}

export function reasons(account: Account): string[] {
  const found: string[] = [];
  if (account.breach === 'found') found.push(`Leaked ${account.breach_count.toLocaleString('en')} times`);
  if (account.reused) found.push('Reused');
  if (account.similar) found.push('Variation of another');
  if (['very_weak', 'weak', 'fair'].includes(account.band)) found.push(account.band === "fair" ? "Only fair strength" : "Easy to guess");
  return found;
}
