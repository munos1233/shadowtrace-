"""Root pytest configuration for OpenHarmony EDR Probe SOC backend tests."""

from __future__ import annotations

import os
import random
from typing import Any


def pytest_collection_modifyitems(config: Any, items: list[Any]) -> None:
    del config
    seed = os.environ.get("SHADOWTRACE_TEST_SHUFFLE_SEED")
    if seed is None or seed == "":
        return
    rng = random.Random(seed)
    rng.shuffle(items)
