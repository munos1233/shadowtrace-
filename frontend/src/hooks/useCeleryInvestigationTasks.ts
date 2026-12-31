import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { InvestigationTrack } from "../types/event";
import { ApiError } from "../services/apiClient";
import { getInvestigationCapability, getInvestigationIntent, getTask } from "../services/eventApi";
import {
  isTerminalTaskState, normalizeTaskState, shouldAcceptTaskStateUpdate, validTask,
} from "../utils/investigationTaskTracking";

const POLL_INTERVAL_MS = 3_000;
const MAX_POLL_FAILURES = 5;
const MAX_TRACKS = 128;
const CONCURRENCY = 6;
const TRACK_STORE = "soc.investigation.tracks";
type Track = InvestigationTrack & { restoring?: boolean };
type Input = Pick<Track, "event_id" | "task_id"> & Partial<Track>;

function readStoredTracks(): Map<string, Track> {
  try {
    const rows: Input[] = JSON.parse(sessionStorage.getItem(TRACK_STORE) ?? "[]");
    const active = new Map<string, Track>();
    for (const row of rows.slice(-MAX_TRACKS)) {
      // 老版本只保存 Celery 任务。存储只作为定位线索，路由恢复后必须重新授权。
      const mode = row?.task_mode ?? "celery";
      if (typeof row?.event_id !== "string" || !row.event_id || typeof row.task_id !== "string" ||
          !row.task_id || !["background", "celery"].includes(mode) ||
          (mode === "background" && !row.intent_id) ||
          (row.intent_id != null && typeof row.intent_id !== "string") ||
          typeof row.state !== "string" || isTerminalTaskState(row.state)) continue;
      active.set(row.event_id, {
        event_id: row.event_id, task_id: row.task_id, intent_id: row.intent_id ?? null,
        task_mode: mode, revision: row.revision ?? 0, state: "PENDING", restoring: true,
      });
    }
    return active;
  } catch {
    return new Map();
  }
}

function writeStoredTracks(tracks: Map<string, Track>, eventId?: string) {
  try {
    // 详情页只更新自己的记录，不遗忘列表上其他还在排队的调查。
    const active = eventId ? readStoredTracks() : new Map<string, Track>();
    if (eventId) active.delete(eventId);
    for (const [id, track] of tracks) {
      if (!isTerminalTaskState(track.state)) active.set(id, track);
    }
    sessionStorage.setItem(TRACK_STORE, JSON.stringify([...active.values()].slice(-MAX_TRACKS)
      .map(({ event_id, task_id, intent_id, revision, task_mode }) =>
        ({ event_id, task_id, intent_id, revision, task_mode, state: "PENDING" }))));
  } catch {
    // 禁用会话存储时仍可跟踪当前页上的任务。
  }
}

/** 受理后读回持久化调查意图。仅旧版 Celery 定位记录需要按任务号查。 */
export function useInvestigationTasks(enabled: boolean, refresh?: () => void, eventId?: string) {
  const [tracks, setTracks] = useState(() => {
    const saved = readStoredTracks();
    return eventId ? new Map([...saved].filter(([id]) => id === eventId)) : saved;
  });
  const current = useRef(tracks);
  const onRefresh = useRef(refresh);
  const timer = useRef<number>();
  const pollTimer = useRef<number>();
  const inFlight = useRef(new Set<Track>());
  const failures = useRef(new Map<string, number>());
  const nextPoll = useRef(new Map<string, number>());
  const active = useRef(false);
  onRefresh.current = refresh;

  const refreshSoon = useCallback(() => {
    if (timer.current !== undefined || !active.current) return;
    timer.current = window.setTimeout(() => {
      timer.current = undefined;
      onRefresh.current?.();
    }, 200);
  }, []);

  const replace = useCallback((id: string, value?: Track) => {
    const next = new Map(current.current);
    next.delete(id);
    if (value) next.set(id, value);
    else {
      failures.current.delete(id);
      nextPoll.current.delete(id);
    }
    // 终态仅用于当前页面提示，滚动保留最近的一批，活跃调查继续读回。
    if (next.size > MAX_TRACKS) {
      for (const [key, item] of next) {
        if (!isTerminalTaskState(item.state)) continue;
        next.delete(key);
        failures.current.delete(key);
        nextPoll.current.delete(key);
        if (next.size <= MAX_TRACKS) break;
      }
    }
    current.current = next;
    writeStoredTracks(next, eventId);
    setTracks(next);
  }, [eventId]);

  const registerTrack = useCallback((input: Input) => {
    const id = input.event_id;
    const old = current.current.get(id);
    if (old?.intent_id && old.intent_id === input.intent_id && old.revision > (input.revision ?? 1)) return;
    failures.current.delete(id);
    nextPoll.current.delete(id);
    replace(id, {
      event_id: id, task_id: input.task_id, intent_id: input.intent_id ?? null,
      revision: input.revision ?? 1, task_mode: input.task_mode ?? "celery",
      state: normalizeTaskState(input.state ?? "PENDING"), event_status: input.event_status,
    });
  }, [replace]);

  const clearTrack = useCallback((id: string) => {
    if (current.current.has(id)) replace(id);
  }, [replace]);

  const read = useCallback(async (id: string, track: Track) => {
    const fresh = () => active.current && current.current.get(id) === track;
    const forget = () => {
      if (fresh()) {
        clearTrack(id);
        refreshSoon();
      }
    };
    let target = track;
    try {
      if (track.restoring) {
        const { data } = await getInvestigationCapability(id);
        if (!fresh()) return;
        if (data.event_id !== id || data.can_review_evidence !== true) return forget();
        if (data.active_task) {
          if (!validTask(data.active_task, id)) return forget();
          target = data.active_task;
        } else if (data.task_mode !== track.task_mode) return forget();
      }
      const { data } = target.intent_id
        ? await getInvestigationIntent(target.intent_id)
        : await getTask(target.task_id);
      if (!fresh()) return;
      if (data.event_id !== id || (target.intent_id && data.intent_id !== target.intent_id)) {
        return forget();
      }
      if (!validTask(data, id) || data.task_mode !== target.task_mode ||
          data.revision < target.revision ||
          ((!target.intent_id || data.revision === target.revision) && data.task_id !== target.task_id)) {
        if (!track.poll_interrupted) {
          replace(id, { ...track, poll_interrupted: true });
          refreshSoon();
        }
        return;
      }
      if (!track.restoring && data.revision === track.revision &&
          track.state !== data.state && !shouldAcceptTaskStateUpdate(track.state, data.state)) return;
      failures.current.delete(id);
      if (track.restoring || track.event_status !== data.event_status ||
          isTerminalTaskState(data.state)) refreshSoon();
      if (track.restoring || track.poll_interrupted || data.state !== track.state ||
          data.task_id !== track.task_id || data.event_status !== track.event_status ||
          data.intent_id !== track.intent_id || data.revision !== track.revision) {
        replace(id, { ...data, poll_interrupted: false });
      }
    } catch (error) {
      if (!fresh()) return;
      if (error instanceof ApiError && [401, 403, 404].includes(error.status ?? 0)) return forget();
      const count = (failures.current.get(id) ?? 0) + 1;
      failures.current.set(id, count);
      if (count >= MAX_POLL_FAILURES && !track.poll_interrupted) {
        replace(id, { ...track, poll_interrupted: true });
        refreshSoon();
      }
    }
  }, [clearTrack, refreshSoon, replace]);

  const poll = useCallback(() => {
    window.clearTimeout(pollTimer.current);
    const now = Date.now();
    let wake = Infinity;
    for (const [id, track] of current.current) {
      if (inFlight.current.size >= CONCURRENCY) break;
      if (isTerminalTaskState(track.state) || inFlight.current.has(track)) continue;
      const due = nextPoll.current.get(id) ?? 0;
      if (due > now) {
        wake = Math.min(wake, due);
        continue;
      }
      nextPoll.current.set(id, now + (track.task_mode === "background" ? 2 : 1) * POLL_INTERVAL_MS);
      inFlight.current.add(track);
      void read(id, track).finally(() => {
        inFlight.current.delete(track);
        if (active.current) poll();
      });
    }
    if (Number.isFinite(wake) && inFlight.current.size < CONCURRENCY) {
      pollTimer.current = window.setTimeout(poll, wake - now);
    }
  }, [read]);

  useEffect(() => {
    if (!enabled) return;
    active.current = true;
    return () => {
      active.current = false;
      window.clearTimeout(timer.current);
      timer.current = undefined;
      window.clearTimeout(pollTimer.current);
    };
  }, [enabled]);

  useEffect(() => {
    if (enabled) poll();
  }, [enabled, tracks, poll]);

  const tracksByEventId = useMemo(
    () => new Map([...tracks].filter(([, track]) => enabled && !track.restoring)),
    [enabled, tracks],
  );
  return { tracksByEventId, registerTrack, clearTrack, refreshSoon };
}
