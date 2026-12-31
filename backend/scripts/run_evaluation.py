"""CLI entry for mock-only evaluation runs (ISSUE-105 / #608)."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from scripts.evaluation_targets import evaluation_database_url

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
DEFAULT_DATASET = REPO_ROOT / "data" / "evaluation" / "shadowtrace_demo_v1"


def should_exit_nonzero_for_gate(artifact, threshold_path: Path | None) -> bool:
    """Return True when CLI should exit 1 for gate failure (respects required_gate)."""
    if artifact.gate is None:
        return False
    verdict = artifact.gate.verdict.value
    if verdict == "fail_closed":
        return True
    if verdict == "fail":
        if threshold_path is not None and threshold_path.is_file():
            from app.evaluation.threshold import load_threshold_manifest

            return load_threshold_manifest(threshold_path).required_gate
    return False


def resolve_code_sha(explicit: str | None) -> str:
    if explicit and explicit.strip():
        return explicit.strip()
    env_sha = os.environ.get("EVAL_CODE_SHA", "").strip()
    if env_sha:
        return env_sha
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "0000000"


def _apply_migrations(database_url: str) -> None:
    from alembic import command
    from alembic.config import Config

    os.environ["DATABASE_URL"] = database_url
    alembic_cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    command.upgrade(alembic_cfg, "head")


async def _resolve_manifest(
    truth_service,
    session_factory,
    dataset_dir: Path,
    *,
    tenant_id: str | None,
    skip_fixture_load: bool,
):
    from app.evaluation.fixture_loader import load_fixture_dataset, load_fixture_manifest

    if skip_fixture_load:
        raw = load_fixture_manifest(dataset_dir)
        resolved_tenant = tenant_id or str(raw.get("tenant_id", "")).strip()
        dataset_id = str(raw.get("dataset_id", "")).strip()
        dataset_version = str(raw.get("dataset_version", "")).strip()
        if not resolved_tenant or not dataset_id or not dataset_version:
            raise ValueError("manifest must include tenant_id, dataset_id, dataset_version")
        manifest = await truth_service.get_dataset_manifest(
            tenant_id=resolved_tenant,
            dataset_id=dataset_id,
            dataset_version=dataset_version,
        )
        return manifest.case_count, manifest

    async with session_factory() as session:
        async with session.begin():
            truths, manifest = await load_fixture_dataset(
                truth_service,
                dataset_dir,
                tenant_id=tenant_id,
            )
    return len(truths), manifest


async def _run(args: argparse.Namespace) -> int:
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.evaluation.diff import diff_against_baseline
    from app.evaluation.fixture_loader import load_fixture_manifest, parse_release_refs
    from app.evaluation.runner import run_fixture_evaluation
    from app.models.evaluation_run import EvaluationRunArtifact
    from app.services.evaluation_truth_service import EvaluationTruthService

    dataset_dir = Path(args.dataset_dir)
    manifest_raw = load_fixture_manifest(dataset_dir)
    release_refs = parse_release_refs(manifest_raw)
    if args.config_profile != "mock_p0":
        release_refs = release_refs.model_copy(update={"config_profile": args.config_profile})
    threshold_path: Path | None
    if args.threshold_manifest:
        threshold_path = Path(args.threshold_manifest)
    else:
        candidate = dataset_dir / "threshold_manifest.json"
        threshold_path = candidate if candidate.is_file() else None

    engine = create_async_engine(args.database_url)
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)
    truth_service = EvaluationTruthService(session_factory)

    loaded_cases, manifest = await _resolve_manifest(
        truth_service,
        session_factory,
        dataset_dir,
        tenant_id=args.tenant_id,
        skip_fixture_load=args.skip_fixture_load,
    )

    artifact = await run_fixture_evaluation(
        truth_service,
        manifest,
        seed=args.seed,
        code_sha=resolve_code_sha(args.code_sha),
        release_refs=release_refs,
        threshold_manifest_path=threshold_path,
        dataset_dir=dataset_dir,
    )

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(artifact.model_dump(mode="json"), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "run_id": artifact.run_id,
                "status": artifact.status.value,
                "artifact_hash": artifact.artifact_hash,
                "case_count": artifact.aggregates.case_count,
                "pass_rate": artifact.aggregates.pass_rate,
                "gate_verdict": artifact.gate.verdict.value if artifact.gate else None,
                "quarantine_active": artifact.gate.quarantine_active if artifact.gate else False,
                "replay_fidelity": artifact.config.replay_fidelity,
                "quality_metrics": {
                    metric.metric_id: metric.value
                    for metric in (
                        artifact.quality_report.metrics if artifact.quality_report else []
                    )
                },
                "output": str(output_path),
                "loaded_cases": loaded_cases,
            },
            indent=2,
        )
    )

    if args.compare_baseline is not None:
        baseline_payload = json.loads(args.compare_baseline.read_text(encoding="utf-8"))
        baseline = EvaluationRunArtifact.model_validate(baseline_payload)
        drift = diff_against_baseline(baseline, artifact)
        if drift:
            print(
                json.dumps(
                    {
                        "baseline_compare": "failed",
                        "baseline_path": str(args.compare_baseline),
                        "diffs": [item.model_dump(mode="json") for item in drift],
                    },
                    indent=2,
                ),
                file=sys.stderr,
            )
            await engine.dispose()
            return 1
        print(
            json.dumps(
                {
                    "baseline_compare": "passed",
                    "baseline_path": str(args.compare_baseline),
                },
                indent=2,
            )
        )

    await engine.dispose()
    if artifact.status.value != "completed":
        return 1
    if should_exit_nonzero_for_gate(artifact, threshold_path):
        return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Run mock-only evaluation pipeline.")
    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=DEFAULT_DATASET,
        help="Fixture dataset directory containing manifest.json and cases/",
    )
    parser.add_argument("--tenant-id", default=None, help="Override tenant id from manifest")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic replay seed")
    parser.add_argument("--code-sha", default=None, help="Pinned code SHA (defaults to git HEAD)")
    parser.add_argument(
        "--config-profile",
        default="mock_p0",
        help="Release config profile label stored in artifact",
    )
    parser.add_argument(
        "--threshold-manifest",
        type=Path,
        default=None,
        help="Threshold manifest path (defaults to dataset threshold_manifest.json)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "artifacts" / "evaluation" / "latest_run.json",
        help="Artifact JSON output path",
    )
    parser.add_argument(
        "--database-url",
        type=evaluation_database_url,
        required=True,
        help="PostgreSQL URL for canonical truth persistence",
    )
    parser.add_argument(
        "--migrate",
        action="store_true",
        help="Apply Alembic migrations before loading fixtures (CI uses separate step)",
    )
    parser.add_argument(
        "--skip-fixture-load",
        action="store_true",
        help="Skip fixture persistence; read canonical truth already present in PostgreSQL",
    )
    parser.add_argument(
        "--compare-baseline",
        type=Path,
        default=None,
        help="Pinned baseline artifact JSON; fail when structural output drifts",
    )
    args = parser.parse_args()

    if args.migrate:
        _apply_migrations(args.database_url)

    import asyncio

    raise SystemExit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
