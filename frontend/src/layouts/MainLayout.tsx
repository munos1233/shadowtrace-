/** Main layout — Ant Design sidebar + header + content (ISSUE-067). */

import { useState, useEffect } from "react";
import { Outlet, useNavigate, useLocation } from "react-router-dom";
import { Layout, Menu, Badge, Space } from "antd";
import type { MenuProps } from "antd";
import {
  UnorderedListOutlined,
  FileSearchOutlined,
  CheckCircleOutlined,
  ToolOutlined,
  BellOutlined,
  DashboardOutlined,
  BookOutlined,
  SafetyCertificateOutlined,
} from "@ant-design/icons";
import { useApprovalStore } from "../stores/approvalStore";
import GlobalSearchBox from "../components/search/GlobalSearchBox";

const { Header, Sider, Content } = Layout;

const menuItems = [
  { key: "/events", icon: <UnorderedListOutlined />, label: "事件看板" },
  { key: "/incidents", icon: <FileSearchOutlined />, label: "待调查案件" },
  { key: "/approvals", icon: <CheckCircleOutlined />, label: "审批中心" },
  { key: "/tools-audit", icon: <ToolOutlined />, label: "工具审计" },
  { key: "/knowledge/reviews", icon: <BookOutlined />, label: "知识审核" },
  { key: "/detection/governance", icon: <SafetyCertificateOutlined />, label: "影子治理" },
  { key: "/dashboard", icon: <DashboardOutlined />, label: "SOC 大屏" },
] satisfies MenuProps["items"];

export default function MainLayout() {
  const [collapsed, setCollapsed] = useState(false);
  const navigate = useNavigate();
  const location = useLocation();

  const unreadCount = useApprovalStore((s) => s.unreadCount);
  const clearUnread = useApprovalStore((s) => s.clearUnread);
  const initGlobalListener = useApprovalStore((s) => s.initGlobalListener);
  const stopPolling = useApprovalStore((s) => s.stopPolling);

  const handleBellClick = () => {
    clearUnread();
    navigate("/approvals");
  };

  useEffect(() => {
    initGlobalListener();
    return () => stopPolling();
  }, [initGlobalListener, stopPolling]);

  const selectedKey = menuItems.find(({ key }) =>
    key === location.pathname || location.pathname.startsWith(`${key}/`),
  )?.key ?? "/events";

  return (
    <Layout style={{ minHeight: "100vh" }}>
      <Sider collapsible collapsed={collapsed} onCollapse={setCollapsed} className="shadowtrace-sidebar">
        <div
          style={{
            height: 48,
            margin: 16,
            color: "#fff",
            fontWeight: 600,
            fontSize: collapsed ? 14 : 18,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            whiteSpace: "nowrap",
            overflow: "hidden",
          }}
        >
          {collapsed ? "ST" : "ShadowTrace"}
        </div>
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[selectedKey]}
          items={menuItems}
          onClick={({ key }) => navigate(key)}
        />
      </Sider>
      <Layout>
        <Header className="shadowtrace-header"
          style={{
            background: "#fff",
            padding: "0 24px",
            borderBottom: "1px solid #f0f0f0",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            fontSize: 16,
            fontWeight: 500,
          }}
        >
          <span>ShadowTrace — 面向国产操作系统的可信 AI 审计</span>
          <Space size="middle">
            <GlobalSearchBox />
            <Badge count={unreadCount} overflowCount={99} onClick={handleBellClick}>
              <BellOutlined style={{ fontSize: 18, cursor: "pointer" }} />
            </Badge>
          </Space>
        </Header>
        <Content style={{ margin: 16 }}>
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  );
}
