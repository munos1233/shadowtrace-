"""兼容演示入口。演示环境判断和一次授权查询在同一处维护。"""

from app.tools.fixed_evidence import DemoEvidenceQueries, use_demo_grants

__all__ = ["DemoEvidenceQueries", "use_demo_grants"]
