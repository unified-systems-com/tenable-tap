"""The detail reader: concurrent single-id reads, one client per worker, replies in id order (req-tenable-run-configuration-5)."""

import threading
import time

import pytest

from tap_cares.collectors import CeilingExceeded
from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module
from tap_plugin.tenable.collectors.tenable_collector.collector import _DetailReader
from tap_plugin.tenable.transport import ReadFailed


class Clients:
    """Fake clients that record who served what and how many reads were in flight at once."""

    def __init__(self, delay=lambda path_id: 0.0, fail=(), hang=(), hang_for=5.0):
        self.delay, self.fail, self.hang, self.hang_for = delay, set(fail), set(hang), hang_for
        self.made = []
        self.served = []
        self.in_flight = 0
        self.most = 0
        self.lock = threading.Lock()

    def make(self):
        clients = self

        class Client:
            def __init__(self):
                self.busy = False
                self.closed = False

            def get(self, operation, *, path_id):
                assert not self.busy, "a client was shared by two reads"
                self.busy = True
                with clients.lock:
                    clients.in_flight += 1
                    clients.most = max(clients.most, clients.in_flight)
                    clients.served.append((self, path_id))
                try:
                    time.sleep(clients.hang_for if path_id in clients.hang else clients.delay(path_id))
                    if path_id in clients.fail:
                        raise ReadFailed("refused", status=403)
                    return (operation, path_id)
                finally:
                    with clients.lock:
                        clients.in_flight -= 1
                    self.busy = False

            def close(self):
                self.closed = True

        client = Client()
        self.made.append(client)
        return client


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_replies_come_back_in_id_order_whatever_order_they_finish_in():
    ids = [str(n) for n in range(12)]
    clients = Clients(delay=lambda path_id: 0.02 * (12 - int(path_id)))  # the first id finishes last
    reader = _DetailReader(clients.make, 4)
    assert reader.read("plugin", ids, "plugin") == [("plugin", i) for i in ids]
    assert 1 < clients.most <= 4 and len(clients.made) == 4


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_at_concurrency_one_reads_are_strictly_one_at_a_time():
    clients = Clients(delay=lambda path_id: 0.005)
    _DetailReader(clients.make, 1).read("plugin", [str(n) for n in range(6)], "plugin")
    assert clients.most == 1 and len(clients.made) == 1


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_a_failed_read_stays_in_its_place_and_the_rest_are_read():
    clients = Clients(fail={"2"})
    replies = _DetailReader(clients.make, 3).read("scan_result", ["1", "2", "3"], "scan-result-detail")
    assert replies[0] == ("scan_result", "1") and isinstance(replies[1], ReadFailed) and replies[2] == ("scan_result", "3")


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_an_abandoned_read_holds_its_client_until_it_really_ends(monkeypatch):
    monkeypatch.setattr(collector_module, "READ_CEILING_SECONDS", 0.3)
    clients = Clients(hang={"1"}, hang_for=0.5)
    reader = _DetailReader(clients.make, 1)
    replies = reader.read("plugin", ["1", "2"], "plugin")
    # "1" is abandoned at 0.3 s but runs to 0.5 s; "2" gets the one client only then, never alongside it.
    assert isinstance(replies[0], CeilingExceeded) and replies[1] == ("plugin", "2")
    assert clients.most == 1 and len(clients.made) == 1
    assert reader.read("plugin", ["3"], "plugin") == [("plugin", "3")]  # the client is reused once its read ended
    reader.close()
    assert all(client.closed for client in clients.made)


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_stalled_reads_never_put_more_than_the_concurrency_in_flight(monkeypatch):
    monkeypatch.setattr(collector_module, "READ_CEILING_SECONDS", 0.1)
    ids = [str(n) for n in range(10)]
    clients = Clients(hang=set(ids), hang_for=0.25)
    started = time.monotonic()
    replies = _DetailReader(clients.make, 3).read("plugin", ids, "plugin")
    assert all(isinstance(r, CeilingExceeded) for r in replies) and clients.most <= 3
    assert time.monotonic() - started < 3


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_clients_are_made_once_per_run_and_reused_by_later_reads():
    clients = Clients()
    reader = _DetailReader(clients.make, 4)
    reader.read("scan_result", ["1", "2", "3", "4", "5"], "scan-result-detail")
    reader.read("plugin", ["6", "7"], "plugin")
    assert len(clients.made) == 4 and reader.read("plugin", [], "plugin") == []



@pytest.mark.spec("req-tenable-run-configuration-5")
def test_a_stalled_console_costs_one_ceiling_not_one_per_queued_id(monkeypatch):
    monkeypatch.setattr(collector_module, "READ_CEILING_SECONDS", 0.1)
    ids = [str(n) for n in range(30)]
    clients = Clients(hang=set(ids), hang_for=1.0)
    started = time.monotonic()
    replies = _DetailReader(clients.make, 3).read("plugin", ids, "plugin")
    assert all(isinstance(r, CeilingExceeded) for r in replies) and clients.most <= 3
    assert time.monotonic() - started < 0.6  # about two ceilings, not ten


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_close_never_closes_a_client_whose_request_is_still_running(monkeypatch):
    monkeypatch.setattr(collector_module, "READ_CEILING_SECONDS", 0.1)
    clients = Clients(hang={"1"}, hang_for=0.4)
    reader = _DetailReader(clients.make, 1)
    assert isinstance(reader.read("plugin", ["1"], "plugin")[0], CeilingExceeded)
    (client,) = clients.made
    reader.close()
    assert client.busy and not client.closed  # still serving the abandoned request
    time.sleep(0.5)
    assert client.closed and not client.busy  # closed once that request ended


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_a_later_read_does_not_wait_again_for_clients_a_stall_still_holds(monkeypatch):
    monkeypatch.setattr(collector_module, "READ_CEILING_SECONDS", 0.1)
    clients = Clients(hang={"1"}, hang_for=0.8)
    reader = _DetailReader(clients.make, 1)
    reader.read("scan_result", ["1", "2"], "scan-result-detail")  # "1" hangs and "2" gives up waiting
    started = time.monotonic()
    (refused,) = reader.read("plugin", ["3"], "plugin")
    assert isinstance(refused, CeilingExceeded) and time.monotonic() - started < 0.05
    time.sleep(0.8)  # the hung request ends and its client comes free
    assert reader.read("plugin", ["4"], "plugin") == [("plugin", "4")]
