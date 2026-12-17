from __future__ import annotations

import itertools
from unittest.mock import MagicMock

import numpy as np
import pytest

from core.sdr_broker import SDRBroker, SDRFrame, SDRMode
from modules.rf import rf_broker_backend


def _frame(iq):
    return SDRFrame(timestamp=0.0, center_hz=100e6, sample_rate=2_048_000, iq=iq)


@pytest.fixture
def fake_sub():
    sub = MagicMock()
    sub.get_nowait.side_effect = Exception("empty")
    return sub


@pytest.fixture
def fake_broker(monkeypatch, fake_sub):
    broker = MagicMock(spec=SDRBroker)
    broker.hardware_ok = True
    broker.started = False
    broker.subscribe.return_value = fake_sub
    broker_cls = MagicMock()
    broker_cls.get.return_value = broker
    monkeypatch.setattr(rf_broker_backend, "SDRBroker", broker_cls)
    return broker


@pytest.fixture
def steady_clock(monkeypatch):
    clock = MagicMock(side_effect=itertools.count(0.0, 0.5))
    monkeypatch.setattr(rf_broker_backend.time, "monotonic", clock)
    return clock


@pytest.fixture
def expired_clock(monkeypatch):
    clock = MagicMock(side_effect=itertools.count(0.0, 10.0))
    monkeypatch.setattr(rf_broker_backend.time, "monotonic", clock)
    return clock


class TestBrokerBackendInit:
    def test_raises_runtimeerror_when_hardware_not_ok(self, fake_broker):
        fake_broker.hardware_ok = False
        with pytest.raises(RuntimeError, match="RTL-SDR library unavailable"):
            rf_broker_backend.BrokerBackend()
        fake_broker.start.assert_not_called()
        fake_broker.subscribe.assert_not_called()

    def test_starts_broker_when_not_started(self, fake_broker):
        fake_broker.started = False
        rf_broker_backend.BrokerBackend(
            freq_hz=433.92e6, sample_rate=1_024_000, gain=20.0, ppm=5, device_index=1
        )
        fake_broker.start.assert_called_once_with(
            center_hz=433.92e6,
            sample_rate=1_024_000,
            gain=20.0,
            ppm=5,
            fft_size=2048,
            mode=SDRMode.BOTH,
            frame_interval=0.05,
        )
        fake_broker.tune.assert_not_called()
        fake_broker.set_sample_rate.assert_not_called()
        fake_broker.set_gain.assert_not_called()
        fake_broker.set_ppm.assert_not_called()
        fake_broker.set_mode.assert_not_called()

    def test_reconfigures_broker_when_already_started(self, fake_broker):
        fake_broker.started = True
        rf_broker_backend.BrokerBackend(
            freq_hz=433.92e6, sample_rate=1_024_000, gain=20.0, ppm=5
        )
        fake_broker.start.assert_not_called()
        fake_broker.tune.assert_called_once_with(433.92e6)
        fake_broker.set_sample_rate.assert_called_once_with(1_024_000)
        fake_broker.set_gain.assert_called_once_with(20.0)
        fake_broker.set_ppm.assert_called_once_with(5)
        fake_broker.set_mode.assert_called_once_with(SDRMode.BOTH)

    def test_subscribes_with_expected_name_and_maxsize(self, fake_broker):
        rf_broker_backend.BrokerBackend()
        fake_broker.subscribe.assert_called_once_with("BrokerBackend", maxsize=6)

    def test_sets_hw_name_with_sample_rate_and_gain(self, fake_broker):
        backend = rf_broker_backend.BrokerBackend(sample_rate=2_048_000, gain=49.6)
        assert "2.048" in backend.hw_name
        assert "49.6" in backend.hw_name

    def test_initializes_closed_false_and_empty_buffer(self, fake_broker):
        backend = rf_broker_backend.BrokerBackend()
        assert backend._closed is False
        assert backend._iq_buffer == []
        assert backend._iq_total == 0

    def test_ignores_device_index_parameter(self, fake_broker):
        rf_broker_backend.BrokerBackend(device_index=7)
        _, kwargs = fake_broker.start.call_args
        assert "device_index" not in kwargs


class TestBrokerBackendTune:
    def test_updates_freq_and_calls_broker_tune(self, fake_broker):
        backend = rf_broker_backend.BrokerBackend(freq_hz=100e6)
        backend.tune(433.92e6)
        assert backend._freq_hz == 433.92e6
        fake_broker.tune.assert_called_with(433.92e6)

    def test_flushes_iq_buffer(self, fake_broker, fake_sub):
        backend = rf_broker_backend.BrokerBackend()
        backend._iq_buffer = [np.zeros(4, dtype=np.complex64)]
        backend._iq_total = 4
        fake_sub.get_nowait.side_effect = [1, 2, Exception("empty")]
        backend.tune(200e6)
        assert backend._iq_buffer == []
        assert backend._iq_total == 0

    def test_noop_when_closed(self, fake_broker):
        backend = rf_broker_backend.BrokerBackend()
        backend._closed = True
        fake_broker.tune.reset_mock()
        backend.tune(433.92e6)
        fake_broker.tune.assert_not_called()


class TestBrokerBackendSetGain:
    def test_auto_string_case_insensitive(self, fake_broker):
        backend = rf_broker_backend.BrokerBackend()
        backend.set_gain("AUTO")
        fake_broker.set_gain.assert_called_with("auto")

    def test_numeric_converts_to_float(self, fake_broker):
        backend = rf_broker_backend.BrokerBackend()
        backend.set_gain(40)
        fake_broker.set_gain.assert_called_with(40.0)

    def test_noop_when_closed(self, fake_broker):
        backend = rf_broker_backend.BrokerBackend()
        backend._closed = True
        fake_broker.set_gain.reset_mock()
        backend.set_gain(10.0)
        fake_broker.set_gain.assert_not_called()


class TestBrokerBackendReadRaw:
    def test_returns_none_when_closed(self, fake_broker):
        backend = rf_broker_backend.BrokerBackend()
        backend._closed = True
        assert backend.read_raw(10) is None

    def test_single_frame_exact_size(self, fake_broker, fake_sub, steady_clock):
        iq = np.arange(10, dtype=np.complex64)
        fake_sub.get.side_effect = [_frame(iq)]
        backend = rf_broker_backend.BrokerBackend()
        result = backend.read_raw(10)
        np.testing.assert_array_equal(result, iq)
        assert result.dtype == np.complex64
        assert backend._iq_buffer == []
        assert backend._iq_total == 0

    def test_merges_multiple_frames(self, fake_broker, fake_sub, steady_clock):
        iq1 = np.arange(5, dtype=np.complex64)
        iq2 = np.arange(5, 10, dtype=np.complex64)
        fake_sub.get.side_effect = [_frame(iq1), _frame(iq2)]
        backend = rf_broker_backend.BrokerBackend()
        result = backend.read_raw(10)
        np.testing.assert_array_equal(result, np.concatenate([iq1, iq2]))

    def test_keeps_leftover_samples_for_next_read(
        self, fake_broker, fake_sub, steady_clock
    ):
        iq = np.arange(10, dtype=np.complex64)
        fake_sub.get.side_effect = [_frame(iq)]
        backend = rf_broker_backend.BrokerBackend()
        first = backend.read_raw(6)
        np.testing.assert_array_equal(first, iq[:6])
        assert backend._iq_total == 4
        fake_sub.get.side_effect = []
        second = backend.read_raw(4)
        np.testing.assert_array_equal(second, iq[6:])

    def test_skips_none_frames(self, fake_broker, fake_sub, steady_clock):
        iq = np.arange(3, dtype=np.complex64)
        fake_sub.get.side_effect = [None, _frame(iq)]
        backend = rf_broker_backend.BrokerBackend()
        result = backend.read_raw(3)
        np.testing.assert_array_equal(result, iq)

    def test_skips_frames_with_none_iq(self, fake_broker, fake_sub, steady_clock):
        iq = np.arange(3, dtype=np.complex64)
        fake_sub.get.side_effect = [_frame(None), _frame(iq)]
        backend = rf_broker_backend.BrokerBackend()
        result = backend.read_raw(3)
        np.testing.assert_array_equal(result, iq)

    def test_returns_none_on_timeout_with_insufficient_samples(
        self, fake_broker, fake_sub, expired_clock
    ):
        backend = rf_broker_backend.BrokerBackend()
        assert backend.read_raw(10) is None
        fake_sub.get.assert_not_called()

    def test_output_dtype_is_complex64(self, fake_broker, fake_sub, steady_clock):
        iq = np.arange(4, dtype=np.complex128)
        fake_sub.get.side_effect = [_frame(iq)]
        backend = rf_broker_backend.BrokerBackend()
        result = backend.read_raw(4)
        assert result.dtype == np.complex64


class TestBrokerBackendClose:
    def test_sets_closed_and_calls_sub_close(self, fake_broker, fake_sub):
        backend = rf_broker_backend.BrokerBackend()
        backend.close()
        assert backend._closed is True
        fake_sub.close.assert_called_once()

    def test_is_idempotent(self, fake_broker, fake_sub):
        backend = rf_broker_backend.BrokerBackend()
        backend.close()
        fake_sub.close.reset_mock()
        backend.close()
        fake_sub.close.assert_not_called()

    def test_suppresses_exception_from_sub_close(self, fake_broker, fake_sub):
        fake_sub.close.side_effect = RuntimeError("already gone")
        backend = rf_broker_backend.BrokerBackend()
        backend.close()
        assert backend._closed is True


class TestOpenBrokerBackend:
    def test_happy_path_passes_args_and_returns_instance(self, monkeypatch):
        sentinel = object()
        ctor = MagicMock(return_value=sentinel)
        monkeypatch.setattr(rf_broker_backend, "BrokerBackend", ctor)
        result = rf_broker_backend.open_broker_backend(433.92e6, 1_024_000, 20.0, 5, 2)
        ctor.assert_called_once_with(433.92e6, 1_024_000, 20.0, 5, 2)
        assert result is sentinel

    def test_passes_default_parameter_values(self, monkeypatch):
        ctor = MagicMock(return_value=object())
        monkeypatch.setattr(rf_broker_backend, "BrokerBackend", ctor)
        rf_broker_backend.open_broker_backend()
        ctor.assert_called_once_with(100_000_000.0, 2_048_000, 49.6, 0, 0)

    def test_falls_back_to_mock_when_hardware_unavailable(self, monkeypatch):
        monkeypatch.setattr(
            rf_broker_backend,
            "BrokerBackend",
            MagicMock(side_effect=RuntimeError("RTL-SDR library unavailable")),
        )
        sentinel = object()
        mock_ctor = MagicMock(return_value=sentinel)
        monkeypatch.setattr("modules.rf.rf_source.open_mock_backend", mock_ctor)
        result = rf_broker_backend.open_broker_backend(sample_rate=1234, freq_hz=99.0)
        mock_ctor.assert_called_once_with(1234, 99.0)
        assert result is sentinel

    def test_falls_back_to_mock_on_any_other_exception(self, monkeypatch):
        monkeypatch.setattr(
            rf_broker_backend,
            "BrokerBackend",
            MagicMock(side_effect=OSError("broker process crashed")),
        )
        sentinel = object()
        mock_ctor = MagicMock(return_value=sentinel)
        monkeypatch.setattr("modules.rf.rf_source.open_mock_backend", mock_ctor)
        result = rf_broker_backend.open_broker_backend()
        assert result is sentinel

    def test_falls_back_to_mock_on_importerror_too(self, monkeypatch):
        monkeypatch.setattr(
            rf_broker_backend,
            "BrokerBackend",
            MagicMock(side_effect=ImportError("pyrtlsdr missing")),
        )
        sentinel = object()
        mock_ctor = MagicMock(return_value=sentinel)
        monkeypatch.setattr("modules.rf.rf_source.open_mock_backend", mock_ctor)
        result = rf_broker_backend.open_broker_backend()
        assert result is sentinel

    def test_does_not_validate_parameter_ranges(self, monkeypatch):
        ctor = MagicMock(return_value=object())
        monkeypatch.setattr(rf_broker_backend, "BrokerBackend", ctor)
        rf_broker_backend.open_broker_backend(
            freq_hz=-5.0, sample_rate=0, gain=-999.0, ppm=-1, device_index=-1
        )
        ctor.assert_called_once_with(-5.0, 0, -999.0, -1, -1)
