from __future__ import annotations

import io
import json
import logging
import os
import queue
import sys
import types
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import numpy as np
import pytest
from rich.console import Console
from rich.progress import Progress

from modules.rf import rf_recorder
from modules.rf.rf_recorder import (
    DEFAULT_DURATION_S,
    DEFAULT_SAMPLE_RATE,
    SIGMF_DATATYPE,
    SIGMF_VERSION,
    IQCaptureSession,
    IQPlaybackEngine,
    MetadataWriter,
    RecordingConfig,
    RecordingListView,
    RecordingResult,
    RFRecorder,
    _AsyncFileWriter,
    _build_sigmf_meta,
    _locate_meta,
    _parse_meta,
    _resolve_output_path,
    _utc_timestamp,
    _write_json,
)

FROZEN_TS = "20261216T103005Z"
BLOCK_LEN = 128
BLOCK_BYTES = BLOCK_LEN * 8
SAMPLE_RATE = 1000


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeSDR:
    def __init__(
        self,
        clock: FakeClock,
        script: list[Any] | None = None,
        step: float = 1.0,
        dtype: Any = np.complex64,
    ) -> None:
        self.hw_name = "FakeSDR"
        self.calls: list[int] = []
        self._clock = clock
        self._script = script
        self._step = step
        self._dtype = dtype

    def _capturar(self, freq_hz: int) -> np.ndarray | None:
        self.calls.append(freq_hz)
        self._clock.advance(self._step)
        item: Any = np.arange(BLOCK_LEN) * (1 + 1j)
        if self._script is not None:
            item = self._script.pop(0)
        if isinstance(item, BaseException):
            raise item
        if item is None:
            return None
        return np.asarray(item).astype(self._dtype)


class DummyProgress:
    def __init__(self) -> None:
        self.updates: list[tuple[Any, dict[str, float]]] = []

    def update(self, task_id: Any, **kwargs: float) -> None:
        self.updates.append((task_id, kwargs))


class RecordingTelemetry:
    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []

    def registrar_evento(self, event_type: str, message: str) -> None:
        self.events.append((event_type, message))


class FailingTelemetry:
    def registrar_evento(self, event_type: str, message: str) -> None:
        raise RuntimeError("sink down")


@dataclass
class GuardState:
    disk_ok: bool = True
    power_result: tuple[bool, str] = (True, "ok")
    disk_calls: list[Any] = field(default_factory=list)
    power_calls: list[Any] = field(default_factory=list)


class FakeDemodConfig:
    def __init__(self, mode: str, audio_rate: int, volume: float) -> None:
        self.mode = mode
        self.audio_rate = audio_rate
        self.volume = volume


class FakeDemodulator:
    def __init__(
        self, cfg: FakeDemodConfig, sample_rate: int, harness: DemodHarness
    ) -> None:
        self.cfg = cfg
        self.sample_rate = sample_rate
        self.blocks: list[np.ndarray] = []
        self.played: list[Any] = []
        self.stop_calls = 0
        self._harness = harness

    def demodulate(self, block: np.ndarray) -> Any:
        self.blocks.append(block)
        if self._harness.demod_error is not None:
            raise self._harness.demod_error
        return self._harness.audio_script.pop(0)

    def play(self, audio: Any) -> None:
        self.played.append(audio)

    def stop_audio(self) -> None:
        self.stop_calls += 1


@dataclass
class DemodHarness:
    instances: list[FakeDemodulator] = field(default_factory=list)
    audio_script: list[Any] = field(default_factory=list)
    demod_error: Exception | None = None


class FakePlayback:
    def __init__(self) -> None:
        self.calls: list[tuple[Path, str, int]] = []

    def play_file(self, path: Path, mode: str, sample_rate: int) -> None:
        self.calls.append((path, mode, sample_rate))


class FakeListView:
    def __init__(self) -> None:
        self.render_calls = 0

    def render(self) -> None:
        self.render_calls += 1


class _FrozenDatetime(datetime):
    @classmethod
    def now(cls, tz: Any = None) -> datetime:
        return datetime(2026, 12, 16, 10, 30, 5, tzinfo=tz)


@pytest.fixture(autouse=True)
def stub_audio_libs(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "sounddevice",
        "scipy",
        "scipy.signal",
        "scipy.io",
        "scipy.io.wavfile",
    ):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))


@pytest.fixture(autouse=True)
def frozen_timestamp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf_recorder, "_utc_timestamp", lambda: FROZEN_TS)


@pytest.fixture
def tmp_iq_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    iq_dir = tmp_path / "evidence" / "iq"
    monkeypatch.setattr(rf_recorder, "IQ_DIR", iq_dir)
    return iq_dir


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> FakeClock:
    fake = FakeClock()
    monkeypatch.setattr(rf_recorder, "time", SimpleNamespace(monotonic=fake.monotonic))
    return fake


@pytest.fixture
def fake_sdr(clock: FakeClock) -> FakeSDR:
    return FakeSDR(clock)


@pytest.fixture
def dummy_progress() -> DummyProgress:
    return DummyProgress()


@pytest.fixture
def console_buffer() -> io.StringIO:
    return io.StringIO()


@pytest.fixture
def console(console_buffer: io.StringIO) -> Console:
    return Console(
        file=console_buffer, width=200, force_terminal=False, color_system=None
    )


@pytest.fixture
def telemetry() -> RecordingTelemetry:
    return RecordingTelemetry()


@pytest.fixture
def dummy_sentinel(
    console: Console, fake_sdr: FakeSDR, telemetry: RecordingTelemetry
) -> SimpleNamespace:
    return SimpleNamespace(
        console=console, rf=fake_sdr, power=object(), reportes=telemetry
    )


@pytest.fixture
def hardware_guard(monkeypatch: pytest.MonkeyPatch) -> GuardState:
    state = GuardState()

    def check_disk_space(path: Any = ".") -> bool:
        state.disk_calls.append(path)
        return state.disk_ok

    def check_thermal_and_power(power_module: object) -> tuple[bool, str]:
        state.power_calls.append(power_module)
        return state.power_result

    monkeypatch.setattr(
        rf_recorder.HardwareGuard, "check_disk_space", staticmethod(check_disk_space)
    )
    monkeypatch.setattr(
        rf_recorder.HardwareGuard,
        "check_thermal_and_power",
        staticmethod(check_thermal_and_power),
    )
    return state


@pytest.fixture
def recorder(
    dummy_sentinel: SimpleNamespace, tmp_iq_dir: Path, hardware_guard: GuardState
) -> RFRecorder:
    return RFRecorder(dummy_sentinel)


@pytest.fixture
def fake_demod(monkeypatch: pytest.MonkeyPatch) -> DemodHarness:
    harness = DemodHarness()

    def build(cfg: FakeDemodConfig, sample_rate: int) -> FakeDemodulator:
        demod = FakeDemodulator(cfg, sample_rate, harness)
        harness.instances.append(demod)
        return demod

    demod_module = types.ModuleType("modules.rf.rf_demod")
    demod_module.Demodulator = build
    config_module = types.ModuleType("modules.rf.rf_config")
    config_module.DemodConfig = FakeDemodConfig
    monkeypatch.setitem(sys.modules, "modules.rf.rf_demod", demod_module)
    monkeypatch.setitem(sys.modules, "modules.rf.rf_config", config_module)
    return harness


def _result(path: Path, **overrides: Any) -> RecordingResult:
    values: dict[str, Any] = {
        "path": path,
        "freq_mhz": 100.0,
        "sample_rate": SAMPLE_RATE,
        "total_samples": 500,
        "bytes_written": 4000,
        "duration_s": 10,
        "timestamp_utc": FROZEN_TS,
        "hardware": "FakeSDR",
    }
    values.update(overrides)
    return RecordingResult(**values)


def _cfg(**overrides: Any) -> RecordingConfig:
    values: dict[str, Any] = {
        "freq_mhz": 100.0,
        "duration_s": 3,
        "sample_rate": SAMPLE_RATE,
        "name": "cap",
    }
    values.update(overrides)
    return RecordingConfig(**values)


def _write_iq(path: Path, n_samples: int) -> None:
    np.zeros(n_samples, dtype=np.complex64).tofile(str(path))


def test_recordingconfig_defaults_use_module_constants() -> None:
    cfg = RecordingConfig(freq_mhz=433.92)

    assert cfg.duration_s == DEFAULT_DURATION_S
    assert cfg.sample_rate == DEFAULT_SAMPLE_RATE
    assert cfg.name is None
    assert cfg.format == "sigmf"


def test_recordingconfig_freq_hz_converts_mhz_to_int_hz() -> None:
    assert RecordingConfig(freq_mhz=433.92).freq_hz == 433_920_000
    assert isinstance(RecordingConfig(freq_mhz=100.5).freq_hz, int)


def test_recordingconfig_freq_label_uses_three_decimals() -> None:
    assert RecordingConfig(freq_mhz=433.92).freq_label == "433.920 MHz"


def test_recordingconfig_sps_label_uses_two_decimals() -> None:
    assert (
        RecordingConfig(freq_mhz=100.0, sample_rate=2_048_000).sps_label == "2.05 Msps"
    )
    assert RecordingConfig(freq_mhz=100.0, sample_rate=250_000).sps_label == "0.25 Msps"


def test_recordingconfig_build_stem_prefers_explicit_name() -> None:
    assert (
        RecordingConfig(freq_mhz=100.0, name="custom").build_stem(FROZEN_TS) == "custom"
    )


def test_recordingconfig_build_stem_default_includes_freq_and_timestamp() -> None:
    stem = RecordingConfig(freq_mhz=433.92).build_stem(FROZEN_TS)

    assert stem == f"iq_433.920MHz_{FROZEN_TS}"


def test_recordingconfig_build_output_path_sigmf_uses_sigmf_data_extension(
    tmp_iq_dir: Path,
) -> None:
    path = RecordingConfig(freq_mhz=100.0, name="cap").build_output_path(FROZEN_TS)

    assert path == tmp_iq_dir / "cap.sigmf-data"


def test_recordingconfig_build_output_path_legacy_uses_iq_extension(
    tmp_iq_dir: Path,
) -> None:
    path = RecordingConfig(freq_mhz=100.0, name="cap", format="iq").build_output_path(
        FROZEN_TS
    )

    assert path == tmp_iq_dir / "cap.iq"


def test_recordingresult_size_mb_is_decimal_megabytes() -> None:
    assert _result(Path("x.iq"), bytes_written=2_500_000).size_mb == 2.5


def test_recordingresult_actual_duration_divides_samples_by_rate() -> None:
    result = _result(Path("x.iq"), total_samples=1500, sample_rate=1000)

    assert result.actual_duration_s == 1.5


def test_recordingresult_to_legacy_meta_has_exact_spanish_keys() -> None:
    result = _result(Path("x.iq"), freq_mhz=433.92)

    assert result.to_legacy_meta() == {
        "frecuencia_hz": 433_920_000,
        "sample_rate": SAMPLE_RATE,
        "formato": "complex64",
        "byte_order": "little-endian",
        "timestamp_utc": FROZEN_TS,
        "duracion_seg": 10,
        "muestras_totales": 500,
        "hardware": "FakeSDR",
    }


def test_utc_timestamp_formats_utc_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf_recorder, "datetime", _FrozenDatetime)

    assert _utc_timestamp() == "20261216T103005Z"


def test_write_json_persists_indented_utf8(tmp_path: Path) -> None:
    target = tmp_path / "meta.json"

    _write_json(target, {"clave": "ñandú", "n": 1})

    assert json.loads(target.read_text(encoding="utf-8")) == {"clave": "ñandú", "n": 1}
    assert target.read_text(encoding="utf-8").startswith('{\n  "clave"')


def test_build_sigmf_meta_global_section_fields() -> None:
    meta = _build_sigmf_meta(_result(Path("x.sigmf-data"), freq_mhz=433.92), 7)

    assert meta["global"] == {
        "core:datatype": SIGMF_DATATYPE,
        "core:sample_rate": SAMPLE_RATE,
        "core:version": SIGMF_VERSION,
        "core:hw": "FakeSDR",
        "core:description": "APEX SENTINEL capture @ 433.920 MHz",
        "core:author": "rfscanner",
        "core:date": FROZEN_TS,
        "rfscanner:duration_s": 7,
        "rfscanner:samples": 500,
    }


def test_build_sigmf_meta_captures_and_annotations() -> None:
    meta = _build_sigmf_meta(_result(Path("x.sigmf-data"), freq_mhz=433.92), 7)

    assert meta["captures"] == [
        {
            "core:sample_start": 0,
            "core:frequency": 433_920_000,
            "core:datetime": FROZEN_TS,
        }
    ]
    assert meta["annotations"] == []


def test_locate_meta_prefers_sigmf_meta_over_json(tmp_path: Path) -> None:
    iq = tmp_path / "cap.sigmf-data"
    (tmp_path / "cap.sigmf-meta").write_text("{}")
    (tmp_path / "cap.json").write_text("{}")

    assert _locate_meta(iq) == tmp_path / "cap.sigmf-meta"


def test_locate_meta_falls_back_to_json(tmp_path: Path) -> None:
    iq = tmp_path / "cap.iq"
    (tmp_path / "cap.json").write_text("{}")

    assert _locate_meta(iq) == tmp_path / "cap.json"


def test_locate_meta_returns_none_without_sidecar(tmp_path: Path) -> None:
    assert _locate_meta(tmp_path / "cap.iq") is None


def test_parse_meta_sigmf_reads_global_and_captures(tmp_path: Path) -> None:
    meta = tmp_path / "cap.sigmf-meta"
    meta.write_text(
        json.dumps(
            {
                "global": {
                    "core:sample_rate": 250_000,
                    "rfscanner:duration_s": 12,
                    "core:hw": "hackrf",
                },
                "captures": [{"core:frequency": 433_920_000}],
            }
        )
    )

    assert _parse_meta(meta) == (433.92, 250_000, 12.0, "hackrf")


def test_parse_meta_sigmf_missing_fields_uses_defaults(tmp_path: Path) -> None:
    meta = tmp_path / "cap.sigmf-meta"
    meta.write_text(json.dumps({"global": {}}))

    assert _parse_meta(meta) == (0.0, DEFAULT_SAMPLE_RATE, 0.0, "?")


def test_parse_meta_sigmf_empty_captures_yields_zero_frequency(tmp_path: Path) -> None:
    meta = tmp_path / "cap.sigmf-meta"
    meta.write_text(json.dumps({"global": {"core:sample_rate": 8000}, "captures": []}))

    assert _parse_meta(meta) == (0.0, 8000, 0.0, "?")


def test_parse_meta_legacy_reads_spanish_keys(tmp_path: Path) -> None:
    meta = tmp_path / "cap.json"
    meta.write_text(
        json.dumps(
            {
                "sample_rate": 1_024_000,
                "frecuencia_hz": 100_000_000,
                "duracion_seg": 5,
                "hardware": "rtl",
            }
        )
    )

    assert _parse_meta(meta) == (100.0, 1_024_000, 5.0, "rtl")


def test_parse_meta_legacy_missing_fields_uses_defaults(tmp_path: Path) -> None:
    meta = tmp_path / "cap.json"
    meta.write_text("{}")

    assert _parse_meta(meta) == (0.0, DEFAULT_SAMPLE_RATE, 0.0, "?")


def test_parse_meta_invalid_json_raises(tmp_path: Path) -> None:
    meta = tmp_path / "cap.json"
    meta.write_text("{not json")

    with pytest.raises(json.JSONDecodeError):
        _parse_meta(meta)


def test_resolve_output_path_relative_is_joined_to_iq_dir(tmp_iq_dir: Path) -> None:
    assert _resolve_output_path("cap.iq") == tmp_iq_dir / "cap.iq"
    assert _resolve_output_path(Path("sub/cap.iq")) == tmp_iq_dir / "sub" / "cap.iq"


def test_resolve_output_path_absolute_is_preserved(
    tmp_iq_dir: Path, tmp_path: Path
) -> None:
    absolute = tmp_path / "elsewhere" / "cap.iq"

    assert _resolve_output_path(str(absolute)) == absolute


def test_asyncfilewriter_happy_path_writes_all_bytes(tmp_path: Path) -> None:
    target = tmp_path / "out.iq"
    writer = _AsyncFileWriter(target)

    writer.submit(b"abc")
    writer.submit(b"def")

    assert writer.flush_and_close() == 6
    assert target.read_bytes() == b"abcdef"


def test_asyncfilewriter_chunked_writes_preserve_order(tmp_path: Path) -> None:
    target = tmp_path / "out.iq"
    writer = _AsyncFileWriter(target)
    chunks = [bytes([i]) * (i + 1) for i in range(40)]

    for chunk in chunks:
        writer.submit(chunk)
    total = writer.flush_and_close()

    assert total == sum(len(c) for c in chunks)
    assert target.read_bytes() == b"".join(chunks)


def test_asyncfilewriter_flush_without_data_creates_empty_file(tmp_path: Path) -> None:
    target = tmp_path / "out.iq"

    assert _AsyncFileWriter(target).flush_and_close() == 0
    assert target.exists()
    assert target.stat().st_size == 0


def test_asyncfilewriter_submit_propagates_thread_error(tmp_path: Path) -> None:
    writer = _AsyncFileWriter(tmp_path / "missing_dir" / "out.iq")
    writer._thread.join()

    with pytest.raises(RuntimeError, match="IQ writer thread failed") as excinfo:
        writer.submit(b"abc")

    assert isinstance(excinfo.value.__cause__, FileNotFoundError)


def test_asyncfilewriter_flush_and_close_propagates_thread_error(
    tmp_path: Path,
) -> None:
    writer = _AsyncFileWriter(tmp_path / "missing_dir" / "out.iq")
    writer._thread.join()

    with pytest.raises(RuntimeError, match="IQ writer thread failed"):
        writer.flush_and_close()


def test_asyncfilewriter_abort_deletes_partial_file(tmp_path: Path) -> None:
    target = tmp_path / "out.iq"
    writer = _AsyncFileWriter(target)
    writer.submit(b"partial")

    writer.abort()

    assert not target.exists()
    assert not writer._thread.is_alive()


def test_asyncfilewriter_abort_drains_pending_chunks(tmp_path: Path) -> None:
    writer = _AsyncFileWriter(tmp_path / "missing_dir" / "out.iq")
    writer._thread.join()
    writer._queue.put(b"pending-1")
    writer._queue.put(b"pending-2")

    writer.abort()

    assert writer._queue.get_nowait() is None
    assert writer._queue.empty()


def test_asyncfilewriter_abort_tolerates_empty_race(tmp_path: Path) -> None:
    class RacyQueue:
        def __init__(self) -> None:
            self.puts: list[Any] = []

        def empty(self) -> bool:
            return False

        def get_nowait(self) -> bytes:
            raise queue.Empty

        def put(self, item: Any) -> None:
            self.puts.append(item)

    writer = _AsyncFileWriter(tmp_path / "missing_dir" / "out.iq")
    writer._thread.join()
    racy = RacyQueue()
    writer._queue = cast("queue.Queue[bytes | None]", racy)

    writer.abort()

    assert racy.puts == [None]


def test_iqcapturesession_run_writes_three_chunks_and_returns_result(
    tmp_path: Path, clock: FakeClock, fake_sdr: FakeSDR, dummy_progress: DummyProgress
) -> None:
    out = tmp_path / "cap.sigmf-data"
    cfg = _cfg()

    with IQCaptureSession(fake_sdr, cfg, out) as session:
        result = session.run(cast(Progress, dummy_progress), "task")

    assert result is not None
    assert fake_sdr.calls == [cfg.freq_hz] * 3
    assert result.path == out
    assert result.total_samples == 3 * BLOCK_LEN
    assert result.bytes_written == 3 * BLOCK_BYTES
    assert out.stat().st_size == 3 * BLOCK_BYTES
    assert result.freq_mhz == 100.0
    assert result.sample_rate == SAMPLE_RATE
    assert result.duration_s == 3
    assert result.timestamp_utc == FROZEN_TS
    assert result.hardware == "FakeSDR"


def test_iqcapturesession_run_reports_progress_per_block(
    tmp_path: Path, fake_sdr: FakeSDR, dummy_progress: DummyProgress
) -> None:
    with IQCaptureSession(fake_sdr, _cfg(), tmp_path / "cap.iq") as session:
        session.run(cast(Progress, dummy_progress), "task")

    assert dummy_progress.updates == [
        ("task", {"completed": 0.0}),
        ("task", {"completed": 1.0}),
        ("task", {"completed": 2.0}),
    ]


def test_iqcapturesession_run_casts_blocks_to_complex64(
    tmp_path: Path, clock: FakeClock, dummy_progress: DummyProgress
) -> None:
    sdr = FakeSDR(clock, dtype=np.complex128)
    out = tmp_path / "cap.iq"

    with IQCaptureSession(sdr, _cfg(duration_s=1), out) as session:
        result = session.run(cast(Progress, dummy_progress), "task")

    assert result is not None
    assert result.bytes_written == BLOCK_LEN * 8
    assert np.fromfile(str(out), dtype=np.complex64).shape == (BLOCK_LEN,)


def test_iqcapturesession_run_stops_early_when_source_returns_none(
    tmp_path: Path, clock: FakeClock, dummy_progress: DummyProgress
) -> None:
    block = np.ones(BLOCK_LEN, dtype=np.complex64)
    sdr = FakeSDR(clock, script=[block, None])

    with IQCaptureSession(sdr, _cfg(duration_s=10), tmp_path / "cap.iq") as session:
        result = session.run(cast(Progress, dummy_progress), "task")

    assert result is not None
    assert result.total_samples == BLOCK_LEN
    assert result.duration_s == 10
    assert len(sdr.calls) == 2


def test_iqcapturesession_run_keyboard_interrupt_keeps_captured_samples(
    tmp_path: Path,
    clock: FakeClock,
    dummy_progress: DummyProgress,
    caplog: pytest.LogCaptureFixture,
) -> None:
    block = np.ones(BLOCK_LEN, dtype=np.complex64)
    sdr = FakeSDR(clock, script=[block, KeyboardInterrupt()])
    out = tmp_path / "cap.iq"

    with (
        caplog.at_level(logging.INFO, logger="sentinel.rf.recorder"),
        IQCaptureSession(sdr, _cfg(duration_s=10), out) as session,
    ):
        result = session.run(cast(Progress, dummy_progress), "task")

    assert result is not None
    assert result.total_samples == BLOCK_LEN
    assert out.stat().st_size == BLOCK_BYTES
    assert "interrupted by user" in caplog.text


def test_iqcapturesession_run_keyboard_interrupt_without_samples_returns_none(
    tmp_path: Path, clock: FakeClock, dummy_progress: DummyProgress
) -> None:
    sdr = FakeSDR(clock, script=[KeyboardInterrupt()])
    out = tmp_path / "cap.iq"

    with IQCaptureSession(sdr, _cfg(duration_s=10), out) as session:
        result = session.run(cast(Progress, dummy_progress), "task")

    assert result is None
    assert not out.exists()


def test_iqcapturesession_run_without_samples_returns_none_and_deletes_file(
    tmp_path: Path, clock: FakeClock, dummy_progress: DummyProgress
) -> None:
    sdr = FakeSDR(clock, script=[None])
    out = tmp_path / "cap.iq"

    with IQCaptureSession(sdr, _cfg(), out) as session:
        result = session.run(cast(Progress, dummy_progress), "task")

    assert result is None
    assert not out.exists()


def test_iqcapturesession_run_zero_duration_captures_nothing(
    tmp_path: Path, fake_sdr: FakeSDR, dummy_progress: DummyProgress
) -> None:
    out = tmp_path / "cap.iq"

    with IQCaptureSession(fake_sdr, _cfg(duration_s=0), out) as session:
        result = session.run(cast(Progress, dummy_progress), "task")

    assert result is None
    assert fake_sdr.calls == []
    assert not out.exists()


def test_iqcapturesession_hardware_defaults_to_unknown_without_hw_name(
    tmp_path: Path, fake_sdr: FakeSDR, dummy_progress: DummyProgress
) -> None:
    del fake_sdr.hw_name

    with IQCaptureSession(fake_sdr, _cfg(duration_s=1), tmp_path / "cap.iq") as session:
        result = session.run(cast(Progress, dummy_progress), "task")

    assert result is not None
    assert result.hardware == "unknown"


def test_iqcapturesession_exit_with_error_aborts_and_deletes_file(
    tmp_path: Path, clock: FakeClock, dummy_progress: DummyProgress
) -> None:
    block = np.ones(BLOCK_LEN, dtype=np.complex64)
    sdr = FakeSDR(clock, script=[block, RuntimeError("usb lost")])
    out = tmp_path / "cap.iq"

    with (
        pytest.raises(RuntimeError, match="usb lost"),
        IQCaptureSession(sdr, _cfg(duration_s=10), out) as session,
    ):
        session.run(cast(Progress, dummy_progress), "task")

    assert not out.exists()


def test_iqcapturesession_exit_without_enter_is_noop(
    tmp_path: Path, fake_sdr: FakeSDR
) -> None:
    session = IQCaptureSession(fake_sdr, _cfg(), tmp_path / "cap.iq")

    assert session.__exit__(None, None, None) is None
    assert not (tmp_path / "cap.iq").exists()


def test_metadatawriter_persist_sigmf_writes_sigmf_meta_next_to_data(
    tmp_path: Path, tmp_iq_dir: Path
) -> None:
    data_path = tmp_path / "cap.sigmf-data"
    result = _result(data_path, freq_mhz=433.92)

    MetadataWriter.persist(result, _cfg(duration_s=7))

    meta = json.loads((tmp_path / "cap.sigmf-meta").read_text(encoding="utf-8"))
    assert meta == _build_sigmf_meta(result, 7)
    assert not (tmp_iq_dir / "cap.json").exists()


def test_metadatawriter_persist_legacy_writes_json_in_iq_dir(tmp_iq_dir: Path) -> None:
    tmp_iq_dir.mkdir(parents=True)
    result = _result(tmp_iq_dir / "cap.iq")

    MetadataWriter.persist(result, _cfg(format="iq"))

    legacy = json.loads((tmp_iq_dir / "cap.json").read_text(encoding="utf-8"))
    assert legacy == result.to_legacy_meta()


def test_metadatawriter_persist_legacy_without_name_uses_timestamped_stem(
    tmp_iq_dir: Path,
) -> None:
    tmp_iq_dir.mkdir(parents=True)
    result = _result(tmp_iq_dir / "ignored.iq")

    MetadataWriter.persist(result, _cfg(format="iq", name=None))

    assert (tmp_iq_dir / f"iq_100.000MHz_{FROZEN_TS}.json").exists()


def test_iqplaybackengine_play_file_demodulates_every_full_block(
    tmp_path: Path,
    console: Console,
    console_buffer: io.StringIO,
    fake_demod: DemodHarness,
) -> None:
    path = tmp_path / "cap.iq"
    _write_iq(path, 2500)
    fake_demod.audio_script = [np.array([0.1, 0.2]), None]

    IQPlaybackEngine(console).play_file(path, "nfm", SAMPLE_RATE)

    (demod,) = fake_demod.instances
    assert demod.sample_rate == SAMPLE_RATE
    assert (demod.cfg.mode, demod.cfg.audio_rate, demod.cfg.volume) == (
        "nfm",
        48_000,
        0.85,
    )
    assert [len(b) for b in demod.blocks] == [1000, 1000]
    assert len(demod.played) == 1
    assert demod.stop_calls == 1
    output = console_buffer.getvalue()
    assert "2,500 samples" in output
    assert "2 blocks" in output
    assert "Playback complete" in output


def test_iqplaybackengine_play_file_skips_empty_audio(
    tmp_path: Path, console: Console, fake_demod: DemodHarness
) -> None:
    path = tmp_path / "cap.iq"
    _write_iq(path, 2000)
    fake_demod.audio_script = [np.array([]), None]

    IQPlaybackEngine(console).play_file(path, "wfm", SAMPLE_RATE)

    (demod,) = fake_demod.instances
    assert demod.played == []
    assert demod.stop_calls == 1


def test_iqplaybackengine_play_file_shorter_than_one_block_plays_nothing(
    tmp_path: Path,
    console: Console,
    console_buffer: io.StringIO,
    fake_demod: DemodHarness,
) -> None:
    path = tmp_path / "cap.iq"
    _write_iq(path, 10)

    IQPlaybackEngine(console).play_file(path, "wfm", SAMPLE_RATE)

    (demod,) = fake_demod.instances
    assert demod.blocks == []
    assert demod.stop_calls == 1
    assert "0 blocks" in console_buffer.getvalue()


def test_iqplaybackengine_play_file_uses_sample_rate_from_metadata(
    tmp_path: Path,
    console: Console,
    console_buffer: io.StringIO,
    fake_demod: DemodHarness,
) -> None:
    path = tmp_path / "cap.sigmf-data"
    _write_iq(path, 500)
    (tmp_path / "cap.sigmf-meta").write_text(
        json.dumps({"global": {"core:sample_rate": 250}, "captures": [{}]})
    )
    fake_demod.audio_script = [None, None]

    IQPlaybackEngine(console).play_file(path, "wfm", DEFAULT_SAMPLE_RATE)

    (demod,) = fake_demod.instances
    assert demod.sample_rate == 250
    assert [len(b) for b in demod.blocks] == [250, 250]
    assert "Metadata loaded from: cap.sigmf-meta" in console_buffer.getvalue()


def test_iqplaybackengine_play_file_falls_back_on_corrupt_metadata(
    tmp_path: Path,
    console: Console,
    fake_demod: DemodHarness,
    caplog: pytest.LogCaptureFixture,
) -> None:
    path = tmp_path / "cap.iq"
    _write_iq(path, 10)
    (tmp_path / "cap.json").write_text("{broken")

    with caplog.at_level(logging.WARNING, logger="sentinel.rf.recorder"):
        IQPlaybackEngine(console).play_file(path, "wfm", 4000)

    assert fake_demod.instances[0].sample_rate == 4000
    assert "Could not parse metadata" in caplog.text


def test_iqplaybackengine_play_file_unreadable_file_returns_without_demod(
    tmp_path: Path,
    console: Console,
    console_buffer: io.StringIO,
    fake_demod: DemodHarness,
) -> None:
    IQPlaybackEngine(console).play_file(tmp_path / "absent.iq", "wfm", SAMPLE_RATE)

    assert fake_demod.instances == []
    output = console_buffer.getvalue()
    assert "Failed to read IQ file" in output
    assert "Playback complete" not in output


def test_iqplaybackengine_play_file_stops_audio_when_demodulation_fails(
    tmp_path: Path, console: Console, fake_demod: DemodHarness
) -> None:
    path = tmp_path / "cap.iq"
    _write_iq(path, 1000)
    fake_demod.demod_error = ValueError("bad block")

    with pytest.raises(ValueError, match="bad block"):
        IQPlaybackEngine(console).play_file(path, "wfm", SAMPLE_RATE)

    assert fake_demod.instances[0].stop_calls == 1


def test_recordinglistview_render_without_files_prints_notice(
    tmp_path: Path, console: Console, console_buffer: io.StringIO
) -> None:
    RecordingListView(console, tmp_path).render()

    assert "No IQ recordings found." in console_buffer.getvalue()


def test_recordinglistview_render_orders_by_mtime_descending(
    tmp_path: Path, console: Console, console_buffer: io.StringIO
) -> None:
    for name, mtime in (
        ("old.iq", 1_000),
        ("new.sigmf-data", 3_000),
        ("mid.iq", 2_000),
    ):
        file_path = tmp_path / name
        file_path.write_bytes(b"\0" * 1_500_000)
        os.utime(file_path, (mtime, mtime))
    (tmp_path / "notes.txt").write_text("ignored")

    RecordingListView(console, tmp_path).render()

    output = console_buffer.getvalue()
    assert (
        output.index("new.sigmf-data") < output.index("mid.iq") < output.index("old.iq")
    )
    assert "notes.txt" not in output
    assert "1.5 MB" in output
    assert "IQ RECORDINGS" in output


def test_recordinglistview_render_includes_metadata_info(
    tmp_path: Path, console: Console, console_buffer: io.StringIO
) -> None:
    (tmp_path / "cap.iq").write_bytes(b"\0" * 8)
    (tmp_path / "cap.json").write_text(
        json.dumps(
            {
                "sample_rate": 1000,
                "frecuencia_hz": 100_000_000,
                "duracion_seg": 5,
                "hardware": "rtl",
            }
        )
    )

    RecordingListView(console, tmp_path).render()

    assert "100.000 MHz · 5s · rtl" in console_buffer.getvalue()


def test_recordinglistview_build_info_label_without_metadata_is_empty(
    tmp_path: Path, console: Console
) -> None:
    assert (
        RecordingListView(console, tmp_path)._build_info_label(tmp_path / "cap.iq")
        == ""
    )


def test_recordinglistview_build_info_label_with_corrupt_metadata_is_empty(
    tmp_path: Path, console: Console
) -> None:
    (tmp_path / "cap.json").write_text("{broken")

    assert (
        RecordingListView(console, tmp_path)._build_info_label(tmp_path / "cap.iq")
        == ""
    )


def test_recordinglistview_build_info_label_formats_sigmf_metadata(
    tmp_path: Path, console: Console
) -> None:
    (tmp_path / "cap.sigmf-meta").write_text(
        json.dumps(
            {
                "global": {"rfscanner:duration_s": 12, "core:hw": "hackrf"},
                "captures": [{"core:frequency": 433_920_000}],
            }
        )
    )

    label = RecordingListView(console, tmp_path)._build_info_label(
        tmp_path / "cap.sigmf-data"
    )

    assert label == "433.920 MHz · 12s · hackrf"


def test_rfrecorder_init_creates_iq_dir_and_wires_collaborators(
    dummy_sentinel: SimpleNamespace, tmp_iq_dir: Path
) -> None:
    rec = RFRecorder(dummy_sentinel)

    assert tmp_iq_dir.is_dir()
    assert rec._console is dummy_sentinel.console
    assert rec._playback._console is dummy_sentinel.console
    assert rec._list_view._iq_dir == tmp_iq_dir


def test_rfrecorder_init_without_console_creates_default_console(
    tmp_iq_dir: Path,
) -> None:
    rec = RFRecorder(SimpleNamespace())

    assert isinstance(rec._console, Console)


def test_rfrecorder_record_happy_path_returns_path_and_persists_sigmf(
    recorder: RFRecorder,
    tmp_iq_dir: Path,
    hardware_guard: GuardState,
) -> None:
    path = recorder.record(_cfg())

    assert path == tmp_iq_dir / "cap.sigmf-data"
    assert path.stat().st_size == 3 * BLOCK_BYTES
    meta = json.loads((tmp_iq_dir / "cap.sigmf-meta").read_text(encoding="utf-8"))
    assert meta["global"]["core:sample_rate"] == SAMPLE_RATE
    assert meta["global"]["core:hw"] == "FakeSDR"
    assert meta["global"]["rfscanner:samples"] == 3 * BLOCK_LEN
    assert meta["global"]["core:date"] == FROZEN_TS
    assert meta["captures"][0]["core:frequency"] == 100_000_000


def test_rfrecorder_record_happy_path_checks_guards_and_emits_telemetry(
    recorder: RFRecorder,
    dummy_sentinel: SimpleNamespace,
    telemetry: RecordingTelemetry,
    console_buffer: io.StringIO,
    tmp_iq_dir: Path,
    hardware_guard: GuardState,
) -> None:
    recorder.record(_cfg())

    assert hardware_guard.disk_calls == [tmp_iq_dir]
    assert hardware_guard.power_calls == [dummy_sentinel.power]
    assert telemetry.events == [("RF_REC", "IQ recording: 100.000 MHz, 0.4s, 0.0 MB")]
    output = console_buffer.getvalue()
    assert "Recording 100.000 MHz" in output
    assert "fmt=SIGMF" in output
    assert "Recording complete" in output


def test_rfrecorder_record_legacy_format_writes_iq_and_json(
    recorder: RFRecorder, tmp_iq_dir: Path
) -> None:
    path = recorder.record(_cfg(format="iq", name="legacy"))

    assert path == tmp_iq_dir / "legacy.iq"
    legacy = json.loads((tmp_iq_dir / "legacy.json").read_text(encoding="utf-8"))
    assert legacy["frecuencia_hz"] == 100_000_000
    assert legacy["muestras_totales"] == 3 * BLOCK_LEN
    assert legacy["hardware"] == "FakeSDR"
    assert not (tmp_iq_dir / "legacy.sigmf-meta").exists()


def test_rfrecorder_record_without_name_uses_timestamped_filename(
    recorder: RFRecorder, tmp_iq_dir: Path
) -> None:
    path = recorder.record(_cfg(name=None))

    assert path == tmp_iq_dir / f"iq_100.000MHz_{FROZEN_TS}.sigmf-data"


def test_rfrecorder_record_aborts_when_disk_is_full(
    recorder: RFRecorder,
    fake_sdr: FakeSDR,
    hardware_guard: GuardState,
    console_buffer: io.StringIO,
) -> None:
    hardware_guard.disk_ok = False

    assert recorder.record(_cfg()) is None
    assert hardware_guard.power_calls == []
    assert fake_sdr.calls == []
    assert "Disco lleno" in console_buffer.getvalue()


def test_rfrecorder_record_aborts_when_power_check_fails(
    recorder: RFRecorder,
    fake_sdr: FakeSDR,
    hardware_guard: GuardState,
    console_buffer: io.StringIO,
) -> None:
    hardware_guard.power_result = (False, "CPU too hot")

    assert recorder.record(_cfg()) is None
    assert fake_sdr.calls == []
    assert "ABORTADO: CPU too hot" in console_buffer.getvalue()


def test_rfrecorder_record_fails_when_rf_source_is_none(
    recorder: RFRecorder,
    dummy_sentinel: SimpleNamespace,
    console_buffer: io.StringIO,
    tmp_iq_dir: Path,
) -> None:
    dummy_sentinel.rf = None

    assert recorder.record(_cfg()) is None
    assert "rf module not available" in console_buffer.getvalue()
    assert list(tmp_iq_dir.iterdir()) == []


def test_rfrecorder_record_fails_when_sentinel_has_no_rf_attribute(
    console: Console,
    console_buffer: io.StringIO,
    tmp_iq_dir: Path,
    hardware_guard: GuardState,
) -> None:
    rec = RFRecorder(SimpleNamespace(console=console))

    assert rec.record(_cfg()) is None
    assert "rf module not available" in console_buffer.getvalue()


def test_rfrecorder_record_without_samples_returns_none_and_leaves_no_file(
    recorder: RFRecorder,
    dummy_sentinel: SimpleNamespace,
    clock: FakeClock,
    console_buffer: io.StringIO,
    tmp_iq_dir: Path,
    telemetry: RecordingTelemetry,
) -> None:
    dummy_sentinel.rf = FakeSDR(clock, script=[None])

    assert recorder.record(_cfg()) is None
    assert "No samples captured." in console_buffer.getvalue()
    assert list(tmp_iq_dir.iterdir()) == []
    assert telemetry.events == []


def test_rfrecorder_record_propagates_capture_errors_and_cleans_file(
    recorder: RFRecorder,
    dummy_sentinel: SimpleNamespace,
    clock: FakeClock,
    tmp_iq_dir: Path,
) -> None:
    block = np.ones(BLOCK_LEN, dtype=np.complex64)
    dummy_sentinel.rf = FakeSDR(clock, script=[block, RuntimeError("usb lost")])

    with pytest.raises(RuntimeError, match="usb lost"):
        recorder.record(_cfg(duration_s=10))

    assert list(tmp_iq_dir.iterdir()) == []


def test_rfrecorder_grabar_maps_spanish_arguments_to_config(
    recorder: RFRecorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    received: list[RecordingConfig] = []

    def fake_record(cfg: RecordingConfig) -> Path:
        received.append(cfg)
        return Path("out.iq")

    monkeypatch.setattr(recorder, "record", fake_record)

    result = recorder.grabar(
        433.92, duracion_seg=4, sample_rate=250_000, nombre="n", formato="iq"
    )

    assert result == Path("out.iq")
    assert received == [
        RecordingConfig(
            freq_mhz=433.92, duration_s=4, sample_rate=250_000, name="n", format="iq"
        )
    ]


def test_rfrecorder_grabar_defaults_match_module_constants(
    recorder: RFRecorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    received: list[RecordingConfig] = []
    monkeypatch.setattr(recorder, "record", lambda cfg: received.append(cfg))

    recorder.grabar(100.0)

    assert received == [
        RecordingConfig(
            freq_mhz=100.0,
            duration_s=DEFAULT_DURATION_S,
            sample_rate=DEFAULT_SAMPLE_RATE,
            name=None,
            format="sigmf",
        )
    ]


def test_rfrecorder_playback_missing_file_prints_error_and_skips_engine(
    recorder: RFRecorder,
    monkeypatch: pytest.MonkeyPatch,
    console_buffer: io.StringIO,
    tmp_iq_dir: Path,
) -> None:
    engine = FakePlayback()
    monkeypatch.setattr(recorder, "_playback", engine)

    recorder.playback("absent.iq")

    assert engine.calls == []
    assert f"File not found: {tmp_iq_dir / 'absent.iq'}" in console_buffer.getvalue()


def test_rfrecorder_playback_resolves_relative_name_and_delegates(
    recorder: RFRecorder, monkeypatch: pytest.MonkeyPatch, tmp_iq_dir: Path
) -> None:
    engine = FakePlayback()
    monkeypatch.setattr(recorder, "_playback", engine)
    (tmp_iq_dir / "cap.iq").write_bytes(b"")

    recorder.playback("cap.iq", mode="nfm", sample_rate=48_000)

    assert engine.calls == [(tmp_iq_dir / "cap.iq", "nfm", 48_000)]


def test_rfrecorder_playback_accepts_absolute_path(
    recorder: RFRecorder, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    engine = FakePlayback()
    monkeypatch.setattr(recorder, "_playback", engine)
    target = tmp_path / "outside.iq"
    target.write_bytes(b"")

    recorder.playback(target)

    assert engine.calls == [(target, "wfm", DEFAULT_SAMPLE_RATE)]


def test_rfrecorder_reproducir_delegates_to_playback(
    recorder: RFRecorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[Any, str, int]] = []
    monkeypatch.setattr(
        recorder,
        "playback",
        lambda file, mode, sample_rate: calls.append((file, mode, sample_rate)),
    )

    recorder.reproducir("cap.iq", "am", 8000)

    assert calls == [("cap.iq", "am", 8000)]


def test_rfrecorder_list_recordings_renders_list_view(
    recorder: RFRecorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    view = FakeListView()
    monkeypatch.setattr(recorder, "_list_view", view)

    recorder.list_recordings()

    assert view.render_calls == 1


def test_rfrecorder_listar_delegates_to_list_recordings(
    recorder: RFRecorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(recorder, "list_recordings", lambda: calls.append("listed"))

    recorder.listar()

    assert calls == ["listed"]


def test_rfrecorder_delete_removes_file_and_all_sidecars(
    recorder: RFRecorder, tmp_iq_dir: Path, console_buffer: io.StringIO
) -> None:
    for name in ("x.sigmf-data", "x.sigmf-meta", "x.json", "other.json"):
        (tmp_iq_dir / name).write_text("data")

    recorder.delete("x.sigmf-data")

    assert sorted(p.name for p in tmp_iq_dir.iterdir()) == ["other.json"]
    assert "Deleted: x.sigmf-data" in console_buffer.getvalue()


def test_rfrecorder_delete_legacy_file_removes_json_sidecar_only(
    recorder: RFRecorder, tmp_iq_dir: Path
) -> None:
    for name in ("y.iq", "y.json"):
        (tmp_iq_dir / name).write_text("data")

    recorder.delete("y.iq")

    assert list(tmp_iq_dir.iterdir()) == []


def test_rfrecorder_delete_accepts_absolute_path(
    recorder: RFRecorder, tmp_path: Path
) -> None:
    target = tmp_path / "abs.iq"
    target.write_text("data")

    recorder.delete(str(target))

    assert not target.exists()


def test_rfrecorder_delete_missing_file_reports_not_found(
    recorder: RFRecorder, tmp_iq_dir: Path, console_buffer: io.StringIO
) -> None:
    (tmp_iq_dir / "keep.json").write_text("data")

    recorder.delete("ghost.iq")

    assert "Not found: ghost.iq" in console_buffer.getvalue()
    assert (tmp_iq_dir / "keep.json").exists()


def test_rfrecorder_eliminar_delegates_to_delete(
    recorder: RFRecorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(recorder, "delete", calls.append)

    recorder.eliminar("cap.iq")

    assert calls == ["cap.iq"]


def test_rfrecorder_render_summary_prints_result_details(
    recorder: RFRecorder, console_buffer: io.StringIO, tmp_iq_dir: Path
) -> None:
    result = _result(
        tmp_iq_dir / "cap.iq",
        total_samples=1_234_567,
        bytes_written=2_500_000,
        sample_rate=1000,
    )

    recorder._render_summary(result)

    output = console_buffer.getvalue()
    assert "Recording complete" in output
    assert "cap.iq" in output
    assert "1,234,567" in output
    assert "2.5 MB" in output
    assert "1234.6s" in output
    assert "Compatible with: SDR# · GQRX · GNU Radio · URH · SigMF" in output


def test_rfrecorder_emit_telemetry_registers_rf_rec_event(
    recorder: RFRecorder, telemetry: RecordingTelemetry, tmp_iq_dir: Path
) -> None:
    result = _result(
        tmp_iq_dir / "cap.iq",
        freq_mhz=433.92,
        total_samples=2500,
        bytes_written=2_000_000,
    )

    recorder._emit_telemetry(result)

    assert telemetry.events == [("RF_REC", "IQ recording: 433.920 MHz, 2.5s, 2.0 MB")]


def test_rfrecorder_emit_telemetry_swallows_sink_errors(
    recorder: RFRecorder,
    dummy_sentinel: SimpleNamespace,
    tmp_iq_dir: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    dummy_sentinel.reportes = FailingTelemetry()

    with caplog.at_level(logging.DEBUG, logger="sentinel.rf.recorder"):
        recorder._emit_telemetry(_result(tmp_iq_dir / "cap.iq"))

    assert "Could not emit RF_REC telemetry event: sink down" in caplog.text


def test_rfrecorder_emit_telemetry_tolerates_missing_reportes(
    recorder: RFRecorder, dummy_sentinel: SimpleNamespace, tmp_iq_dir: Path
) -> None:
    del dummy_sentinel.reportes

    recorder._emit_telemetry(_result(tmp_iq_dir / "cap.iq"))
