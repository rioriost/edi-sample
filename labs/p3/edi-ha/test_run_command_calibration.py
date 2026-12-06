import unittest
from datetime import datetime, timedelta, timezone

from run_command_calibration import Observation, PREFIX, command, render
from watch import Rejected, wall_text


NONCE = "7e13f083-012d-47dc-9323-6329c710eb39"
BEGIN = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def at(seconds):
    return BEGIN + timedelta(seconds=seconds)


def response(count, *, state="Running"):
    output = "".join(f"{PREFIX} {NONCE} {i} {wall_text(at((i-1)*16+1))}\n"
                     for i in range(1, count + 1))
    view = {"executionState": state, "output": output, "error": "", "startTime": "2026-11-28T12:00:00Z"}
    if state == "Succeeded":
        view.update(endTime=wall_text(at(49)), exitCode=0)
    return {"id": command(NONCE), "location": "japaneast",
            "properties": {"source": {"script": render(NONCE)}, "asyncExecution": True,
                           "timeoutInSeconds": 75, "instanceView": view}}


class CalibrationTests(unittest.TestCase):
    def test_running_beacons_qualify_only_with_terminal_success(self):
        trial = Observation(NONCE)
        for i in range(1, 4):
            self.assertIsNone(trial.read(response(i), at((i - 1) * 16 + 4)))
        receipt = trial.read(response(3, state="Succeeded"), at(50))
        self.assertEqual(receipt["status"], "qualified")
        self.assertEqual([x["age_ms"] for x in receipt["samples"]], [3000, 3000, 3000])

    def test_terminal_only_or_slow_first_sample_do_not_qualify(self):
        terminal = response(3, state="Succeeded")
        self.assertEqual(Observation(NONCE).read(terminal, at(50))["status"], "not-qualified")
        trial = Observation(NONCE)
        for i, t in enumerate((5.001, 20, 36), 1):
            trial.read(response(i), at(t))
        self.assertEqual(trial.read(terminal, at(50))["status"], "not-qualified")

    def test_different_script_markers_or_process_restart_rejected(self):
        row = response(1)
        row["properties"]["source"]["script"] += "\n"
        with self.assertRaisesRegex(Rejected, "calibration-command"):
            Observation(NONCE).read(row, at(3))

        trial = Observation(NONCE)
        trial.read(response(1), at(3))
        row = response(2)
        row["properties"]["instanceView"]["startTime"] = wall_text(at(1))
        with self.assertRaisesRegex(Rejected, "calibration-start"):
            trial.read(row, at(19))

        row = response(2)
        row["properties"]["instanceView"]["output"] = "incomplete\n"
        with self.assertRaisesRegex(Rejected, "calibration-marker"):
            trial.read(row, at(20))
