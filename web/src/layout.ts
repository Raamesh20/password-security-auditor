import type { Step } from './model';

export interface Point {
  x: number;
  y: number;
  angle: number;
}

/** Radial tree: the leaked account in the middle, each step further out. */
export function radialLayout(origin: number, steps: Step[], ring: number): Map<number, Point> {
  const children = new Map<number, number[]>();
  for (const step of steps) children.set(step.from, [...(children.get(step.from) ?? []), step.account]);
  const depth = new Map(steps.map((step) => [step.account, step.depth]));

  // Later steps always sit deeper, so walking backwards counts leaves in one pass.
  const leaves = new Map<number, number>();
  for (const id of [...steps.map((s) => s.account).reverse(), origin]) {
    const total = (children.get(id) ?? []).reduce((sum, child) => sum + (leaves.get(child) ?? 1), 0);
    leaves.set(id, Math.max(1, total));
  }

  const points = new Map<number, Point>([[origin, { x: 0, y: 0, angle: 0 }]]);
  const place = [{ id: origin, from: -Math.PI / 2, to: Math.PI * 1.5 }];
  for (let item = place.shift(); item; item = place.shift()) {
    const share = (item.to - item.from) / (leaves.get(item.id) ?? 1);
    let cursor = item.from;
    for (const child of children.get(item.id) ?? []) {
      const end = cursor + share * (leaves.get(child) ?? 1);
      const angle = (cursor + end) / 2;
      const radius = ring * (depth.get(child) ?? 1);
      points.set(child, { x: Math.cos(angle) * radius, y: Math.sin(angle) * radius, angle });
      place.push({ id: child, from: cursor, to: end });
      cursor = end;
    }
  }
  return points;
}
