"""独立恢复检查点时无需装配生产调查图。"""

import subprocess
import sys


def test_checkpoint_import_is_lightweight_and_public_exports_still_resolve():
    script = """
import importlib
import sys

from app.orchestration.checkpointer import RedisCheckpointer
from app import orchestration

assert RedisCheckpointer is not None
for name in ("app.tools.registry", "app.orchestration.workflow_graph", "app.agents.evidence_agent"):
    assert name not in sys.modules, name
assert set(orchestration.__all__) == set(orchestration._MODULES)
assert set(orchestration.__all__) <= set(dir(orchestration))
for name, module in orchestration._MODULES.items():
    expected = getattr(importlib.import_module(module), name)
    assert getattr(orchestration, name) is expected
    assert getattr(orchestration, name) is expected
assert not hasattr(orchestration, "unknown_orchestration_hook")
"""
    subprocess.run([sys.executable, "-c", script], check=True)
