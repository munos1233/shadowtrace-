export function formatWhen(value?: string | number | null) {
  if (value == null || value === "") return "—";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "时间未知";
  return date.toLocaleString(undefined, { timeZoneName: "short" });
}
