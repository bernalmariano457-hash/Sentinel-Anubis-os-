from __future__ import annotations

import gc
import socket
import struct
from unittest.mock import MagicMock, call

import numpy as np
import pytest

from modules.rf import rf_source


class _StubBackend(rf_source.SDRBackend):

    def __init__(self):
        self.hw_name = "Stub"
        self.read_raw_calls: list[int] = []
        self.closed = False
        self.close_count = 0
        self._next_result: np.ndarray | None = np.zeros(1, dtype=np.complex64)

    def read_raw(self, n_samples):
        self.read_raw_calls.append(n_samples)
        return self._next_result

    def tune(self, freq_hz):
        self.last_tune = freq_hz

    def set_gain(self, gain):
        self.last_gain = gain

    def close(self):
        self.closed = True
        self.close_count += 1


class _RaisingCloseBackend(rf_source.SDRBackend):

    def read_raw(self, n_samples):
        return None

    def tune(self, freq_hz):
        pass

    def set_gain(self, gain):
        pass

    def close(self):
        raise RuntimeError("close failed")


@pytest.fixture
def fresh_registry(monkeypatch):
    fresh_set = rf_source.weakref.WeakSet()
    monkeypatch.setattr(rf_source, "_active_backends", fresh_set)
    return fresh_set


@pytest.fixture
def fake_rtlsdr_module(monkeypatch):
    fake_module = type(socket)("rtlsdr")
    mock_sdr_instance = MagicMock()
    mock_sdr_instance.read_samples = MagicMock(return_value=[1 + 1j, 2 + 2j])
    fake_module.RtlSdr = MagicMock(return_value=mock_sdr_instance)
    monkeypatch.setitem(__import__("sys").modules, "rtlsdr", fake_module)
    return fake_module, mock_sdr_instance


@pytest.fixture
def mock_socket(monkeypatch):
    sock = MagicMock()
    sock.recv = MagicMock(return_value=b"\x00" * rf_source._TCP_MAGIC_HEADER_BYTES)
    socket_cls = MagicMock(return_value=sock)
    monkeypatch.setattr(rf_source.socket, "socket", socket_cls)
    return sock, socket_cls


@pytest.fixture
def fake_mock_sdr_manager(monkeypatch):
    manager_instance = MagicMock()
    manager_instance.capture = MagicMock(return_value=np.zeros(4, dtype=np.complex64))
    manager_cls = MagicMock(return_value=manager_instance)
    signal_cls = MagicMock(side_effect=lambda **kw: kw)
    monkeypatch.setattr("modules.rf.rf_mock.MockSDRManager", manager_cls)
    monkeypatch.setattr("modules.rf.rf_mock.SyntheticSignal", signal_cls)
    return manager_cls, manager_instance, signal_cls


def test_u8_to_cf32_known_values():
    raw = bytes([0, 0, 127, 127, 255, 255])
    result = rf_source._u8_to_cf32(raw)
    expected = np.array(
        [-1.0 - 1.0j, -0.00392157 - 0.00392157j, 1.0 + 1.0j], dtype=np.complex64
    )
    np.testing.assert_allclose(result, expected, atol=1e-6)


def test_u8_to_cf32_output_length_is_half_input_length():
    raw = bytes(range(0, 20))
    result = rf_source._u8_to_cf32(raw)
    assert len(result) == len(raw) // 2


def test_u8_to_cf32_output_is_complex_dtype():
    result = rf_source._u8_to_cf32(bytes([0, 0]))
    assert result.dtype.kind == "c"


def test_u8_to_cf32_empty_input_returns_empty_array():
    result = rf_source._u8_to_cf32(b"")
    assert len(result) == 0


def test_cf32_to_u8_known_values():
    iq = np.array([0 + 0j, 1 + 1j, -1 - 1j, 2 + 2j], dtype=np.complex64)
    result = rf_source._cf32_to_u8(iq)
    assert result == bytes([127, 127, 255, 255, 0, 0, 255, 255])


def test_cf32_to_u8_output_shape_is_two_bytes_per_sample():
    iq = np.zeros(10, dtype=np.complex64)
    result = rf_source._cf32_to_u8(iq)
    assert len(result) == 20


def test_cf32_to_u8_output_type_is_bytes():
    iq = np.array([0.1 + 0.2j], dtype=np.complex64)
    result = rf_source._cf32_to_u8(iq)
    assert isinstance(result, bytes)


def test_cf32_to_u8_clips_values_above_range():
    iq = np.array([5.0 + 5.0j], dtype=np.complex64)
    result = rf_source._cf32_to_u8(iq)
    assert result == bytes([255, 255])


def test_cf32_to_u8_clips_values_below_range():
    iq = np.array([-5.0 - 5.0j], dtype=np.complex64)
    result = rf_source._cf32_to_u8(iq)
    assert result == bytes([0, 0])


def test_cf32_to_u8_empty_input_returns_empty_bytes():
    result = rf_source._cf32_to_u8(np.array([], dtype=np.complex64))
    assert result == b""


def test_cf32_to_u8_roundtrip_with_u8_to_cf32_within_quantization():
    original = np.array([0.5 + 0.25j, -0.5 - 0.25j, 0.0 + 0.0j], dtype=np.complex64)
    restored = rf_source._u8_to_cf32(rf_source._cf32_to_u8(original))
    np.testing.assert_allclose(restored, original, atol=1.0 / 127.5)


def test_register_backend_adds_to_active_backends(fresh_registry):
    backend = _StubBackend()
    rf_source._register_backend(backend)
    assert backend in fresh_registry
    assert len(fresh_registry) == 1


def test_active_backends_entry_vanishes_after_garbage_collection(fresh_registry):
    backend = _StubBackend()
    rf_source._register_backend(backend)
    del backend
    gc.collect()
    assert len(fresh_registry) == 0


def test_close_all_backends_calls_close_on_each_registered_backend(fresh_registry):
    b1, b2 = _StubBackend(), _StubBackend()
    rf_source._register_backend(b1)
    rf_source._register_backend(b2)
    rf_source.close_all_backends()
    assert b1.closed is True
    assert b2.closed is True


def test_close_all_backends_continues_after_one_backend_raises(fresh_registry):
    failing = _RaisingCloseBackend()
    ok = _StubBackend()
    rf_source._register_backend(failing)
    rf_source._register_backend(ok)
    rf_source.close_all_backends()
    assert ok.closed is True


def test_close_all_backends_with_empty_registry_does_nothing(fresh_registry):
    rf_source.close_all_backends()
    assert len(fresh_registry) == 0


def test_sdrbackend_as_source_calls_read_raw_with_chunk_size():
    backend = _StubBackend()
    source = backend.as_source(sample_rate=1_000_000)
    source()
    assert backend.read_raw_calls == [100_000]


def test_sdrbackend_as_source_converts_iq_to_bytes():
    backend = _StubBackend()
    backend._next_result = np.array([0 + 0j], dtype=np.complex64)
    source = backend.as_source(sample_rate=10)
    result = source()
    assert result == rf_source._cf32_to_u8(backend._next_result)


def test_sdrbackend_as_source_returns_none_when_read_raw_returns_none():
    backend = _StubBackend()
    backend._next_result = None
    source = backend.as_source(sample_rate=10)
    assert source() is None


def test_sdrbackend_as_source_chunk_size_zero_for_small_sample_rate():
    backend = _StubBackend()
    source = backend.as_source(sample_rate=5)
    source()
    assert backend.read_raw_calls == [0]


def test_sdrbackend_context_manager_returns_self():
    backend = _StubBackend()
    with backend as ctx:
        assert ctx is backend


def test_sdrbackend_context_manager_calls_close_on_normal_exit():
    backend = _StubBackend()
    with backend:
        pass
    assert backend.close_count == 1


def test_sdrbackend_context_manager_calls_close_on_exception():
    backend = _StubBackend()
    with pytest.raises(ValueError):
        with backend:
            raise ValueError("boom")
    assert backend.close_count == 1


def test_rtlsdrbackend_init_raises_importerror_when_pyrtlsdr_missing(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "rtlsdr", None)
    with pytest.raises(ImportError):
        rf_source._RTLSDRBackend(100e6, 2_048_000, 40.0, 0, 0)


def test_rtlsdrbackend_init_configures_hardware(fake_rtlsdr_module, fresh_registry):
    _, mock_sdr = fake_rtlsdr_module
    backend = rf_source._RTLSDRBackend(100_000_000.0, 2_048_000, 40.0, 1, 0)
    assert mock_sdr.sample_rate == 2_048_000
    assert mock_sdr.center_freq == 100_000_000
    assert mock_sdr.gain == 40.0
    assert mock_sdr.freq_correction == 1
    assert "RTL-SDR idx=0" in backend.hw_name
    assert backend in fresh_registry


def test_rtlsdrbackend_read_raw_returns_complex64_array(fake_rtlsdr_module):
    _, mock_sdr = fake_rtlsdr_module
    backend = rf_source._RTLSDRBackend(100e6, 2_048_000, 40.0, 0, 0)
    result = backend.read_raw(2)
    mock_sdr.read_samples.assert_called_once_with(2)
    assert result.dtype == np.complex64
    np.testing.assert_allclose(result, np.array([1 + 1j, 2 + 2j], dtype=np.complex64))


def test_rtlsdrbackend_read_raw_returns_none_on_exception(fake_rtlsdr_module):
    _, mock_sdr = fake_rtlsdr_module
    mock_sdr.read_samples.side_effect = RuntimeError("usb error")
    backend = rf_source._RTLSDRBackend(100e6, 2_048_000, 40.0, 0, 0)
    assert backend.read_raw(2) is None


def test_rtlsdrbackend_tune_sets_center_freq(fake_rtlsdr_module):
    _, mock_sdr = fake_rtlsdr_module
    backend = rf_source._RTLSDRBackend(100e6, 2_048_000, 40.0, 0, 0)
    backend.tune(433.92e6)
    assert mock_sdr.center_freq == int(433.92e6)


def test_rtlsdrbackend_set_gain_sets_gain_attr(fake_rtlsdr_module):
    _, mock_sdr = fake_rtlsdr_module
    backend = rf_source._RTLSDRBackend(100e6, 2_048_000, 40.0, 0, 0)
    backend.set_gain(49.6)
    assert mock_sdr.gain == 49.6


def test_rtlsdrbackend_close_calls_sdr_close(fake_rtlsdr_module):
    _, mock_sdr = fake_rtlsdr_module
    backend = rf_source._RTLSDRBackend(100e6, 2_048_000, 40.0, 0, 0)
    backend.close()
    mock_sdr.close.assert_called_once()


def test_rtlsdrbackend_close_suppresses_exception(fake_rtlsdr_module):
    _, mock_sdr = fake_rtlsdr_module
    mock_sdr.close.side_effect = RuntimeError("usb gone")
    backend = rf_source._RTLSDRBackend(100e6, 2_048_000, 40.0, 0, 0)
    backend.close()


def test_tcpbackend_init_sends_handshake_commands_in_order(mock_socket, fresh_registry):
    sock, socket_cls = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100_000_000.0, 2_048_000, 400)
    sock.connect.assert_called_once_with(("127.0.0.1", 1234))
    sock.recv.assert_called_once_with(rf_source._TCP_MAGIC_HEADER_BYTES)
    expected_calls = [
        call(struct.pack(">BI", 0x01, 100_000_000)),
        call(struct.pack(">BI", 0x02, 2_048_000)),
        call(struct.pack(">BI", 0x04, 400)),
        call(struct.pack(">BI", 0x03, 1)),
    ]
    assert sock.sendall.call_args_list == expected_calls
    assert backend in fresh_registry
    assert "rtl_tcp://127.0.0.1:1234" in backend.hw_name


def test_tcpbackend_init_closes_socket_and_reraises_on_connect_failure(mock_socket):
    sock, _ = mock_socket
    sock.connect.side_effect = OSError("refused")
    with pytest.raises(OSError):
        rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    sock.close.assert_called_once()


def test_tcpbackend_read_raw_returns_none_when_socket_is_none(mock_socket):
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    backend._sock = None
    assert backend.read_raw(10) is None


def test_tcpbackend_read_raw_assembles_data_from_multiple_chunks(mock_socket):
    sock, _ = mock_socket
    payload = bytes([10, 20, 30, 40])
    sock.recv.side_effect = [
        b"\x00" * rf_source._TCP_MAGIC_HEADER_BYTES,
        payload[:2],
        payload[2:],
    ]
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    result = backend.read_raw(2)
    np.testing.assert_allclose(result, rf_source._u8_to_cf32(payload))


def test_tcpbackend_read_raw_keeps_surplus_bytes_for_next_read(mock_socket):
    sock, _ = mock_socket
    payload = bytes([10, 20, 30, 40, 50, 60])
    sock.recv.side_effect = [
        b"\x00" * rf_source._TCP_MAGIC_HEADER_BYTES,
        payload,
    ]
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    first = backend.read_raw(2)
    np.testing.assert_allclose(first, rf_source._u8_to_cf32(payload[:4]))
    sock.recv.side_effect = [b""]
    second = backend.read_raw(1)
    np.testing.assert_allclose(second, rf_source._u8_to_cf32(payload[4:]))


def test_tcpbackend_read_raw_returns_none_on_empty_recv(mock_socket):
    sock, _ = mock_socket
    sock.recv.side_effect = [
        b"\x00" * rf_source._TCP_MAGIC_HEADER_BYTES,
        b"",
    ]
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    assert backend.read_raw(10) is None


def test_tcpbackend_read_raw_returns_none_on_timeout_with_insufficient_data(
    mock_socket,
):
    sock, _ = mock_socket
    sock.recv.side_effect = [
        b"\x00" * rf_source._TCP_MAGIC_HEADER_BYTES,
        TimeoutError(),
    ]
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    assert backend.read_raw(10) is None


def test_tcpbackend_read_raw_returns_none_on_buffer_overflow(mock_socket, monkeypatch):
    sock, _ = mock_socket
    monkeypatch.setattr(rf_source, "_TCP_MAX_BUFFER_BYTES", 4)
    monkeypatch.setattr(rf_source, "_TCP_RECV_CHUNK_BYTES", 2)
    sock.recv.side_effect = [
        b"\x00" * rf_source._TCP_MAGIC_HEADER_BYTES,
        b"\x01\x02",
        b"\x01\x02",
        b"\x01\x02",
    ]
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    assert backend.read_raw(100) is None


def test_tcpbackend_tune_sends_freq_command_and_updates_current_freq(mock_socket):
    sock, _ = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    sock.sendall.reset_mock()
    backend.tune(433.92e6)
    sock.sendall.assert_called_once_with(struct.pack(">BI", 0x01, int(433.92e6)))
    assert backend._current_freq_hz == 433.92e6


def test_tcpbackend_tune_noop_when_socket_is_none(mock_socket):
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    backend._sock = None
    backend.tune(433.92e6)


def test_tcpbackend_tune_reconnects_on_send_failure(mock_socket):
    sock, socket_cls = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    sock.sendall.side_effect = OSError("broken pipe")
    new_sock = MagicMock()
    new_sock.recv = MagicMock(return_value=b"\x00" * rf_source._TCP_MAGIC_HEADER_BYTES)
    socket_cls.return_value = new_sock
    backend.tune(433.92e6)
    assert backend._sock is new_sock


def test_tcpbackend_tune_logs_and_survives_when_reconnect_also_fails(mock_socket):
    sock, socket_cls = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    sock.sendall.side_effect = OSError("broken pipe")
    socket_cls.side_effect = OSError("connection refused")
    backend.tune(433.92e6)
    assert backend._sock is None


def test_tcpbackend_set_gain_auto_sends_zero(mock_socket):
    sock, _ = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    sock.sendall.reset_mock()
    backend.set_gain("auto")
    sock.sendall.assert_called_once_with(struct.pack(">BI", 0x04, 0))


def test_tcpbackend_set_gain_numeric_scales_by_ten(mock_socket):
    sock, _ = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    sock.sendall.reset_mock()
    backend.set_gain(40.5)
    sock.sendall.assert_called_once_with(struct.pack(">BI", 0x04, 405))


def test_tcpbackend_set_gain_noop_when_socket_is_none(mock_socket):
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    backend._sock = None
    backend.set_gain(10.0)


def test_tcpbackend_set_gain_logs_warning_on_send_failure(mock_socket):
    sock, _ = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    sock.sendall.side_effect = OSError("broken pipe")
    backend.set_gain(10.0)


def test_tcpbackend_close_sets_socket_none(mock_socket):
    sock, _ = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    backend.close()
    sock.close.assert_called_once()
    assert backend._sock is None


def test_tcpbackend_close_suppresses_exception(mock_socket):
    sock, _ = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    sock.close.side_effect = RuntimeError("already closed")
    backend.close()
    assert backend._sock is None


def test_tcpbackend_close_is_noop_when_already_closed(mock_socket):
    sock, _ = mock_socket
    backend = rf_source._TCPBackend("127.0.0.1", 1234, 100e6, 2_048_000, 400)
    backend.close()
    sock.close.reset_mock()
    backend.close()
    sock.close.assert_not_called()


def test_filebackend_init_raises_filenotfounderror_for_missing_path(tmp_path):
    missing = tmp_path / "missing.iq"
    with pytest.raises(FileNotFoundError):
        rf_source._FileBackend(str(missing))


def test_filebackend_init_opens_existing_file_and_sets_hw_name(
    tmp_path, fresh_registry
):
    p = tmp_path / "sample.iq"
    p.write_bytes(bytes([0, 0, 1, 1]))
    backend = rf_source._FileBackend(str(p))
    assert backend.hw_name == "FILE:sample.iq"
    assert backend in fresh_registry
    backend.close()


def test_filebackend_read_raw_returns_expected_samples(tmp_path):
    data = bytes([0, 0, 127, 127, 255, 255])
    p = tmp_path / "sample.iq"
    p.write_bytes(data)
    backend = rf_source._FileBackend(str(p), loop=False)
    result = backend.read_raw(3)
    np.testing.assert_allclose(result, rf_source._u8_to_cf32(data))
    backend.close()


def test_filebackend_read_raw_loops_when_enabled(tmp_path):
    data = bytes([0, 0, 1, 1])
    p = tmp_path / "sample.iq"
    p.write_bytes(data)
    backend = rf_source._FileBackend(str(p), loop=True)
    first = backend.read_raw(2)
    second = backend.read_raw(2)
    np.testing.assert_allclose(first, second)
    backend.close()


def test_filebackend_read_raw_returns_none_at_eof_when_loop_disabled(tmp_path):
    data = bytes([0, 0, 1, 1])
    p = tmp_path / "sample.iq"
    p.write_bytes(data)
    backend = rf_source._FileBackend(str(p), loop=False)
    backend.read_raw(2)
    assert backend.read_raw(2) is None
    backend.close()


def test_filebackend_read_raw_truncates_odd_length_data(tmp_path):
    data = bytes([10, 20, 30])
    p = tmp_path / "sample.iq"
    p.write_bytes(data)
    backend = rf_source._FileBackend(str(p), loop=False)
    result = backend.read_raw(2)
    np.testing.assert_allclose(result, rf_source._u8_to_cf32(data[:2]))
    assert len(result) == 1
    backend.close()


def test_filebackend_read_raw_returns_none_for_empty_file(tmp_path):
    p = tmp_path / "empty.iq"
    p.write_bytes(b"")
    backend = rf_source._FileBackend(str(p), loop=False)
    assert backend.read_raw(2) is None
    backend.close()


def test_filebackend_read_raw_returns_none_for_empty_file_with_loop_enabled(tmp_path):
    p = tmp_path / "empty.iq"
    p.write_bytes(b"")
    backend = rf_source._FileBackend(str(p), loop=True)
    assert backend.read_raw(2) is None
    backend.close()


def test_filebackend_tune_is_noop(tmp_path):
    p = tmp_path / "sample.iq"
    p.write_bytes(bytes([0, 0]))
    backend = rf_source._FileBackend(str(p))
    backend.tune(100e6)
    backend.close()


def test_filebackend_set_gain_is_noop(tmp_path):
    p = tmp_path / "sample.iq"
    p.write_bytes(bytes([0, 0]))
    backend = rf_source._FileBackend(str(p))
    backend.set_gain(10.0)
    backend.close()


def test_filebackend_close_closes_file_handle(tmp_path):
    p = tmp_path / "sample.iq"
    p.write_bytes(bytes([0, 0]))
    backend = rf_source._FileBackend(str(p))
    backend.close()
    assert backend._fh.closed is True


def test_filebackend_close_suppresses_exception(tmp_path, monkeypatch):
    p = tmp_path / "sample.iq"
    p.write_bytes(bytes([0, 0]))
    backend = rf_source._FileBackend(str(p))
    monkeypatch.setattr(
        backend._fh, "close", MagicMock(side_effect=RuntimeError("io error"))
    )
    backend.close()


def test_mockbackend_init_adds_default_demo_signals(fake_mock_sdr_manager):
    _, manager_instance, signal_cls = fake_mock_sdr_manager
    rf_source._MockBackend()
    assert manager_instance.add_signal.call_count == len(
        rf_source._DEFAULT_DEMO_SIGNALS
    )
    assert signal_cls.call_count == len(rf_source._DEFAULT_DEMO_SIGNALS)


def test_mockbackend_init_adds_custom_demo_signals(fake_mock_sdr_manager):
    _, manager_instance, _ = fake_mock_sdr_manager
    custom = ((100.0, -40.0, "tone", 1000.0), (200.0, -50.0, "nfm", 2000.0))
    rf_source._MockBackend(demo_signals=custom)
    assert manager_instance.add_signal.call_count == 2


def test_mockbackend_init_registers_backend(fake_mock_sdr_manager, fresh_registry):
    backend = rf_source._MockBackend()
    assert backend in fresh_registry
    assert "MockSDR" in backend.hw_name


def test_mockbackend_read_raw_calls_manager_capture(fake_mock_sdr_manager):
    _, manager_instance, _ = fake_mock_sdr_manager
    backend = rf_source._MockBackend(sample_rate=1000, freq_hz=50.0)
    backend.read_raw(10)
    manager_instance.capture.assert_called_once_with(50, 10, t_offset=0.0)


def test_mockbackend_read_raw_advances_time_offset(fake_mock_sdr_manager):
    _, manager_instance, _ = fake_mock_sdr_manager
    backend = rf_source._MockBackend(sample_rate=1000, freq_hz=50.0)
    backend.read_raw(100)
    backend.read_raw(100)
    second_call_kwargs = manager_instance.capture.call_args_list[1].kwargs
    assert second_call_kwargs["t_offset"] == pytest.approx(0.1)


def test_mockbackend_tune_updates_freq_used_on_next_capture(fake_mock_sdr_manager):
    _, manager_instance, _ = fake_mock_sdr_manager
    backend = rf_source._MockBackend(sample_rate=1000, freq_hz=50.0)
    backend.tune(75.0)
    backend.read_raw(10)
    manager_instance.capture.assert_called_once_with(75, 10, t_offset=0.0)


def test_mockbackend_set_gain_is_noop(fake_mock_sdr_manager):
    backend = rf_source._MockBackend()
    backend.set_gain(10.0)


def test_mockbackend_close_is_noop(fake_mock_sdr_manager):
    backend = rf_source._MockBackend()
    backend.close()


def test_open_mock_backend_returns_mockbackend_instance(fake_mock_sdr_manager):
    backend = rf_source.open_mock_backend()
    assert isinstance(backend, rf_source._MockBackend)


def test_open_rtlsdr_backend_passes_args_to_rtlsdrbackend(monkeypatch):
    sentinel = object()
    ctor = MagicMock(return_value=sentinel)
    monkeypatch.setattr(rf_source, "_RTLSDRBackend", ctor)
    result = rf_source.open_rtlsdr_backend(100e6, 2_048_000, 40.0, 1, 2)
    ctor.assert_called_once_with(100e6, 2_048_000, 40.0, 1, 2)
    assert result is sentinel


def test_open_rtlsdr_backend_reraises_importerror(monkeypatch):
    monkeypatch.setattr(
        rf_source, "_RTLSDRBackend", MagicMock(side_effect=ImportError("no pyrtlsdr"))
    )
    with pytest.raises(ImportError):
        rf_source.open_rtlsdr_backend()


def test_open_rtlsdr_backend_falls_back_to_mock_on_other_exception(monkeypatch):
    monkeypatch.setattr(
        rf_source, "_RTLSDRBackend", MagicMock(side_effect=RuntimeError("no device"))
    )
    sentinel = object()
    mock_ctor = MagicMock(return_value=sentinel)
    monkeypatch.setattr(rf_source, "_MockBackend", mock_ctor)
    result = rf_source.open_rtlsdr_backend(sample_rate=1234, freq_hz=99.0)
    mock_ctor.assert_called_once_with(1234, 99.0)
    assert result is sentinel


def test_open_tcp_backend_delegates_to_tcpbackend(monkeypatch):
    sentinel = object()
    ctor = MagicMock(return_value=sentinel)
    monkeypatch.setattr(rf_source, "_TCPBackend", ctor)
    result = rf_source.open_tcp_backend("host", 1, 2.0, 3, 4)
    ctor.assert_called_once_with("host", 1, 2.0, 3, 4)
    assert result is sentinel


def test_open_file_backend_delegates_to_filebackend(monkeypatch):
    sentinel = object()
    ctor = MagicMock(return_value=sentinel)
    monkeypatch.setattr(rf_source, "_FileBackend", ctor)
    result = rf_source.open_file_backend("path.iq", loop=False)
    ctor.assert_called_once_with("path.iq", False)
    assert result is sentinel


def test_open_backend_is_alias_for_open_rtlsdr_backend():
    assert rf_source.open_backend is rf_source.open_rtlsdr_backend


def test_tcp_backend_alias_is_open_tcp_backend():
    assert rf_source.tcp_backend is rf_source.open_tcp_backend


def test_file_backend_alias_is_open_file_backend():
    assert rf_source.file_backend is rf_source.open_file_backend


def test_mock_backend_alias_is_open_mock_backend():
    assert rf_source.mock_backend is rf_source.open_mock_backend
