import { message } from "antd";
import { useLayoutEffect, useRef } from "react";
import type { Action } from "../types/action";
import type { ApprovalFeedback } from "../utils/approvalFeedback";

// 仅保留本页在途或仍可见的提示。旧请求晚归、旧提示的关闭回调都不能覆盖新一轮。
export function useApprovalFeedback(scope: string | null, actions: Action[]) {
  const [api, holder] = message.useMessage();
  const active = useRef(new Map<string, { round: string }>());

  useLayoutEffect(() => {
    const notices = active.current;
    return () => {
      notices.clear();
      api.destroy();
    };
  }, [api, scope]);

  useLayoutEffect(() => {
    for (const action of actions) {
      const id = action.action_id;
      const notice = active.current.get(id);
      if (notice && action.status === "waiting_approval" && action.approval_id !== notice.round) {
        active.current.delete(id);
        api.destroy(id);
      }
    }
  }, [actions, api]);

  function bind(id: string, round: string) {
    const notice = { round };
    const notices = active.current;
    if (notices.has(id)) api.destroy(id);
    notices.set(id, notice);
    const release = () => {
      if (notices.get(id) === notice) notices.delete(id);
    };
    const send = (type: keyof ApprovalFeedback) => (content: string) => {
      if (notices.get(id) !== notice) return;
      api.open({
        type, content, key: id,
        onClose: release,
      });
    };
    return {
      release,
      success: send("success"), info: send("info"),
      warning: send("warning"), error: send("error"),
    };
  }

  return { holder, bind };
}
