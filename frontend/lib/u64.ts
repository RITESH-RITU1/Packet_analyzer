export function parseU64(s: string): bigint {
  return BigInt(s);
}

export function formatU64(b: bigint): string {
  return new Intl.NumberFormat("en-US").format(b);
}

export function compareU64(a: bigint, b: bigint): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

export function toChartNumber(b: bigint): { value: number; exact: boolean } {
  return {
    value: Number(b),
    exact: b <= MAX_SAFE,
  };
}
