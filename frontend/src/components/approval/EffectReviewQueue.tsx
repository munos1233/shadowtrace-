import { useEffect, useState } from "react";
import { Alert, Button, Drawer, Empty, List, Pagination, Space, Spin, Tag } from "antd";
import { Link } from "react-router-dom";
import apiClient from "../../services/apiClient";

interface ReviewItem {
  action_id: string;
  event_id: string;
  job_id: string;
  tool_name: string;
  target_type: string | null;
  target: string | null;
  accepted_at: string;
  review_since: string;
  status: string;
  effect_verification_status: string | null;
  writeback_status: string | null;
}

interface ReviewPage {
  total: number;
  items: ReviewItem[];
}

const pageSize = 20;

function ReviewList({eventId}: {eventId: string | null}) {
  const [page, setPage] = useState(1);
  const [refresh, setRefresh] = useState(0);
  const [result, setResult] = useState<ReviewPage | "error" | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    setResult(null);
    void apiClient.get<ReviewPage>("/actions/effect-review", {
      signal: controller.signal,
      params: {page, page_size: pageSize, ...(eventId && {event_id: eventId})},
      skipGlobalErrorToast: true,
    }).then(({data}) => {
      if (controller.signal.aborted) return;
      const last = Math.max(1, Math.ceil(data.total / pageSize));
      if (page > last) setPage(last);
      else setResult(data);
    }).catch(() => {
      if (!controller.signal.aborted) setResult("error");
    });
    return () => controller.abort();
  }, [page, refresh, eventId]);

  return (
    <Space direction="vertical" style={{width: "100%"}}>
      <Alert
        showIcon type="warning" message="外部已受理，执行结果仍未知"
        description="请核对供应商记录并联系执行方。后台仅查单，独立效果证据到达后自动移出队列。"
      />
      <Button onClick={() => setRefresh(value => value + 1)} disabled={!result}>刷新复核列表</Button>
      {!result ? <Spin /> : result === "error" ? (
        <Alert type="error" message="复核列表加载失败，请重试" />
      ) : (
        <>
          <List
            dataSource={result.items}
            rowKey="action_id"
            locale={{emptyText: <Empty description="暂无待复核的超期读回" />}}
            renderItem={item => (
              <List.Item>
                <Space direction="vertical" size={4} style={{overflowWrap: "anywhere"}}>
                  <Link to={"/events/" + encodeURIComponent(item.event_id) + "#actions"}>
                    {item.event_id} · {item.tool_name}
                  </Link>
                  <span>目标 {item.target_type} / {item.target}</span>
                  <span>动作 {item.action_id} · 作业 {item.job_id}</span>
                  <span>受理于 {new Date(item.accepted_at).toLocaleString()}</span>
                  <span>等待复核自 {new Date(item.review_since).toLocaleString()}</span>
                  <Space wrap>
                    <Tag color="orange">执行结果未知</Tag>
                    <Tag>效果未核实</Tag>
                    <Tag>来源写回 {item.writeback_status === "accepted" ? "尚未确认" : item.writeback_status ?? "暂无记录"}</Tag>
                  </Space>
                </Space>
              </List.Item>
            )}
          />
          <Pagination
            current={page} pageSize={pageSize} total={result.total}
            showSizeChanger={false} hideOnSinglePage onChange={setPage}
          />
        </>
      )}
    </Space>
  );
}

export default function EffectReviewQueue({eventId}: {eventId: string | null}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button onClick={() => setOpen(true)}>超期效果复核</Button>
      <Drawer title="超期效果复核" open={open} width={560} onClose={() => setOpen(false)}>
        {open && <ReviewList key={eventId ?? ""} eventId={eventId} />}
      </Drawer>
    </>
  );
}
