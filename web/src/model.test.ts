import { expect, test } from 'vitest';
import data from './demo/data.json';
import parity from './demo/parity.json';
import { applyFixes, reach, widestLeak } from './model';
import type { Audit } from './types';

const audit = data.audit as Audit;

test.each(parity)('matches the Python model with $fixed.length fixed', (expected) => {
  const view = applyFixes(audit, new Set(expected.fixed));
  expect(view.accounts.map((a) => a.risk)).toEqual(expected.risks);
  expect(view.accounts.map((a) => a.reach)).toEqual(expected.reach);
  expect(view.health).toBe(expected.health);
});

test('starts with the same order as the audit', () => {
  expect(applyFixes(audit, new Set()).plan.map((a) => a.id)).toEqual(audit.plan);
});

test('fixing everything on the plan clears it', () => {
  expect(applyFixes(audit, new Set(audit.plan)).plan).toEqual([]);
});

test('finds the shortest route and stops at loops', () => {
  const steps = reach(2, { same: [[0, 2]], similar: [], resets: [{ inbox: 0, accounts: [1, 2] }] });
  expect(steps.map((s) => [s.account, s.from, s.via, s.depth])).toEqual([
    [0, 2, 'same', 1],
    [1, 0, 'reset', 2],
  ]);
});

test('headlines a small shop before the inbox, and skips fixed accounts', () => {
  const before = applyFixes(audit, new Set());
  expect(widestLeak(before)?.name).toBe('Shopnest');
  const inbox = before.accounts.find((a) => a.name === 'Inbox Mail')!;
  expect(widestLeak(applyFixes(audit, new Set([inbox.id])))?.id).not.toBe(inbox.id);
  expect(widestLeak(applyFixes(audit, new Set(audit.plan)))).toBeUndefined();
});
