// 兼容旧端非零值。新端显式返回 null 时不可回退，真实评估为零时仍展示零。
export function assessed(value: number | null | undefined, legacy: number): number | undefined {
  const n = value === undefined && legacy > 0 ? legacy : value;
  return n != null && Number.isFinite(n) ? n : undefined;
}
