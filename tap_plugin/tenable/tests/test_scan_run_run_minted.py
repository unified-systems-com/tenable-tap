"""The scan run is a run-minted type: core stamps it with its run's id, and the run inspection lists it.

From tap 0.10 a node type is a run's result by one declaration, the `RunMinted` mixin, never by a
field named `run_id` (req-tap-cares-run-id, tap#1760). Each run of tap's real collection path, then
core's own read of what the run minted (`tap_cares.services.run_inspect.inspect_runs`, the service
behind the `cares.run.inspect` agent tool).
"""

import pytest
from tap_cares.runs import is_run_minted
from tap_cares.services.run_inspect import inspect_runs
from tap_grid.registry import get_model_class

from tap_plugin.tenable.models import TenableScanRun
from tap_plugin.tenable.tests.fakes import SUBMITTED
from tap_plugin.tenable.tests.test_asset_lists import armed_console
from tap_plugin.tenable.tests.test_collector_run import (  # noqa: F401 — fixtures
    Instance,
    _run_collection,
    isolate_collector_registry,
    no_sockets,
    run_against,
    secrets,
)


def test_only_the_scan_run_is_run_minted():
    from django.apps import apps

    minted = sorted(
        model.ENTITY_TYPE
        for model in apps.get_app_config("tenable").get_models()
        if "ENTITY_TYPE" in model.__dict__ and is_run_minted(model)
    )
    assert minted == ["tenable__tenable_scan_run"]
    assert "tap_run_id" in TenableScanRun.NATURAL_KEY
    assert not hasattr(get_model_class("tenable__tenable_scan_run"), "run_id")


@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
@pytest.mark.spec("req-tenable-run-report-3")
@pytest.mark.usefixtures("secrets", "isolate_collector_registry")
def test_each_run_mints_one_scan_run_stamped_with_its_job(monkeypatch):
    first = _run_collection(monkeypatch, armed_console(), armed=True)
    second = _run_collection(monkeypatch, armed_console(), armed=True)

    stored = {run.tap_run_id: run for run in TenableScanRun.objects.all()}
    # One row per run, each stamped with its own job's id: two runs of one configuration, two scan runs.
    assert sorted(stored, key=str) == sorted(
        [first.entity_id, second.entity_id], key=str
    )

    for job in (first, second):
        (run,) = inspect_runs(job_id=job.entity_id)
        assert run.minted_by_type.get("tenable__tenable_scan_run") == 1
        (node,) = [
            n for n in run.minted if n["entity_type"] == "tenable__tenable_scan_run"
        ]
        assert node["entity_id"] == str(stored[job.entity_id].entity_id)


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-run-report-3")
@pytest.mark.usefixtures("secrets")
def test_the_collector_never_sends_the_stamp(monkeypatch):
    """Core is the one source of the run's id: the scan run the collector submits names no tap_run_id."""
    run_against(monkeypatch, Instance().adapter())
    sent = [
        envelope["node"]
        for document in SUBMITTED
        for container in document["batches"]
        for envelope in container["nodes"]
        if envelope["entity"]["entity_type"] == "tenable__tenable_scan_run"
    ]
    assert sent and all("tap_run_id" not in node for node in sent)
