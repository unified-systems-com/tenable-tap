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

    def __init__(self, delay=lambda path_id: 0.0, fail=(), hang=()):
        self.delay, self.fail, self.hang = delay, set(fail), set(hang)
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
                    time.sleep(5 if path_id in clients.hang else clients.delay(path_id))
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
def test_a_read_abandoned_at_the_ceiling_retires_its_client(monkeypatch):
    monkeypatch.setattr(collector_module, "READ_CEILING_SECONDS", 0.2)
    clients = Clients(hang={"1"})
    reader = _DetailReader(clients.make, 1)
    replies = reader.read("plugin", ["1", "2", "3"], "plugin")
    assert isinstance(replies[0], CeilingExceeded) and replies[1:] == [("plugin", "2"), ("plugin", "3")]
    abandoned = clients.served[0][0]
    assert all(client is not abandoned for client, _ in clients.served[1:]) and len(clients.made) == 2
    reader.close()
    assert all(client.closed for client in clients.made)


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_clients_are_made_once_per_run_and_reused_by_later_reads():
    clients = Clients()
    reader = _DetailReader(clients.make, 4)
    reader.read("scan_result", ["1", "2", "3", "4", "5"], "scan-result-detail")
    reader.read("plugin", ["6", "7"], "plugin")
    assert len(clients.made) == 4 and reader.read("plugin", [], "plugin") == []


@pytest.mark.spec("req-tenable-run-configuration-5")
def test_a_replacement_client_that_cannot_be_made_fails_loudly_and_never_hangs(monkeypatch):
    monkeypatch.setattr(collector_module, "READ_CEILING_SECONDS", 0.2)
    clients = Clients(hang={"1"})
    made = []

    def make():
        if made:
            raise RuntimeError("cannot build a client")
        made.append(1)
        return clients.make()

    reader = _DetailReader(make, 1)
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="cannot build"):
        reader.read("plugin", ["1", "2", "3"], "plugin")
    assert time.monotonic() - started < 3
