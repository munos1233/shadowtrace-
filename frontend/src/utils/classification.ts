import type { ClassificationSource, EventType } from "../types/event";

export function isLowConfidenceClassification(
  eventType: EventType | string | undefined,
  source: ClassificationSource | null | undefined,
): boolean {
  if (eventType === "other") return true;
  return source === "heuristic" || source === "llm_fallback";
}
