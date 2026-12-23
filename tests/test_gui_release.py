"""Tests for the GUI's automatic release: only CLEAN downloads that asked for it
are copied to the Mac, and each only once. The VM and CLI are mocked out."""

import unittest
from unittest import mock

from test_server import ServerBase

ID = "abcdef0123"


class Stop(Exception):
    pass


class SyncThread:
    """Runs a worker's background job right away so the test can see its effect."""

    def __init__(self, target, daemon=None):
        self.target = target

    def start(self):
        self.target()


def item(status="scanned", verdict="CLEAN", auto=True, id=ID, lookups="done"):
    return {
        "id": id,
        "status": status,
        "auto_release": auto,
        "scan": {"verdict": verdict, "lookups": lookups} if verdict else None,
    }


class AutoRelease(ServerBase):
    def setUp(self):
        super().setUp()
        State = self.srv.State
        State.auto_released = set()
        State.items = []
        mock.patch.object(self.srv.vmlink, "vm_status", return_value="Running").start()
        self.release = mock.patch.object(self.srv.workers, "release").start()
        self.wake = mock.patch.object(State, "wake").start()
        self.hold_patch = mock.patch.object(self.srv.workers, "hold_over", return_value=True)
        self.hold = self.hold_patch.start()

    def tick(self, items=None, n=1):
        """Run the items worker for n passes over the given download list."""
        if items is not None:
            self.srv.State.items = items
        self.wake.wait.side_effect = [None] * (n - 1) + [Stop()]
        # Only during the tick: the test HTTP server needs real threads.
        with mock.patch.object(self.srv.threading, "Thread", SyncThread), self.assertRaises(Stop):
            self.srv.items_worker()

    def released(self):
        return [c.args[0] for c in self.release.call_args_list]

    def test_clean_released_once(self):
        self.tick([item()], n=3)
        self.assertEqual(self.released(), [ID])

    def test_clean_waits_out_the_day_long_hold(self):
        self.hold.return_value = False
        self.tick([item()], n=3)
        self.assertEqual(self.released(), [])
        self.hold.return_value = True
        self.tick([item()])
        self.assertEqual(self.released(), [ID])

    def test_mac_makes_the_lookups_once_then_releases(self):
        State = self.srv.State
        State.looked_up = set()
        with mock.patch.object(self.srv.vmlink, "cli", return_value="") as cli:
            self.tick([item(lookups="pending")], n=3)
        cli.assert_called_once_with("lookups", ID)
        self.assertEqual(self.released(), [])  # not until the lookups are in
        self.tick([item(lookups="done")])
        self.assertEqual(self.released(), [ID])

    def test_hold_record_is_started_and_kept(self):
        self.hold_patch.stop()
        holds = self.srv.CONF_DIR / "holds"
        with mock.patch.object(self.srv.time, "time", return_value=1_000_000):
            self.assertFalse(self.srv.hold_over(ID, "CLEAN"))
        self.assertEqual((holds / ID).read_text(), "1000000 CLEAN\n")
        with mock.patch.object(self.srv.time, "time", return_value=1_000_000 + 86_399):
            self.assertFalse(self.srv.hold_over(ID, "CLEAN"))
        with mock.patch.object(self.srv.time, "time", return_value=1_000_000 + 86_400):
            self.assertTrue(self.srv.hold_over(ID, "CLEAN"))
        (holds / ID).unlink()

    def test_risky_verdicts_never_auto_released(self):
        for verdict in ("WARNING", "SUSPICIOUS", "INFECTED", None):
            with self.subTest(verdict):
                self.tick([item(verdict=verdict)])
                self.assertEqual(self.released(), [])

    def test_only_when_asked_and_finished(self):
        self.tick(
            [
                item(auto=False),
                item(status="released", id="abcdef0124"),
                item(status="scanning", id="abcdef0125"),
                item(status="downloaded", id="abcdef0126"),
            ]
        )
        self.assertEqual(self.released(), [])

    def test_failed_release_is_not_retried_in_a_loop(self):
        self.release.side_effect = RuntimeError("copy failed")
        with mock.patch.object(self.srv.traceback, "print_exc"):
            self.tick([item()], n=3)
        self.assertEqual(self.released(), [ID])

    def test_deleting_allows_a_fresh_copy_to_auto_release(self):
        self.tick([item()])
        status, _body, _res = self.request("POST", f"/api/items/{ID}/delete", {})
        self.assertEqual(status, 200)
        self.guest.assert_any_call("purge", ID)
        self.tick([item()])
        self.assertEqual(self.released(), [ID, ID])

    def test_never_while_something_else_uses_the_vm(self):
        """A release restores the VM, which would pull it out from under anything else."""
        State = self.srv.State
        State.looked_up = {("abcdef0125", None)}
        for busy, others in (
            ({"add": "Reading"}, []),
            ({"update": "Updating"}, []),
            ({"release:abcdef0124": "Copying"}, []),
            ({}, [item(status="downloading", id="abcdef0125")]),
            ({}, [item(lookups="pending", id="abcdef0125")]),
        ):
            with self.subTest(busy=busy, others=others), mock.patch.object(State, "busy", busy):
                self.tick([item(), *others])
                self.assertEqual(self.released(), [])
        self.tick([item(), item(id="abcdef0124")])
        self.assertEqual(self.released(), [ID])  # one at a time

    def test_manual_release_stops_a_later_auto_release(self):
        self.request("POST", f"/api/items/{ID}/release", {})
        self.tick([item()])
        self.assertEqual(self.released(), [ID])

    def test_copy_again_passes_again(self):
        self.request("POST", f"/api/items/{ID}/release", {"again": True})
        self.release.assert_called_once_with(ID, ["again"])

    def test_release_command_flags(self):
        mock.patch.stopall()  # the real release(), with the CLI mocked
        with (
            mock.patch.object(self.srv.vmlink, "cli", return_value="") as cli,
            mock.patch.object(self.srv.workers, "refresh_items"),
        ):
            self.srv.release(ID, ["force", "again", "program", "no_wait"])
        cli.assert_called_once_with(
            "release", ID, "--force", "--again", "--program", "--no-wait", timeout=self.srv.workers.RELEASE_TIMEOUT
        )

    def test_vpn_failure_rechecks_health(self):
        self.srv.State.items = [item(status="downloading", verdict=None)]
        self.srv.refresh_items.side_effect = lambda: setattr(
            self.srv.State, "items", [item(status="vpn-failed", verdict=None)]
        )
        self.tick()
        self.srv.refresh_health.assert_called()

    def test_vm_stopped_does_nothing(self):
        self.srv.vm_status.return_value = "Stopped"
        self.tick([item()])
        self.assertEqual(self.released(), [])


if __name__ == "__main__":
    unittest.main()
