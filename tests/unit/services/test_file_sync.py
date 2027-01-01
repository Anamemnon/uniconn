# tests/unit/services/test_file_sync.py
"""Unit-тесты для DirectorySynchronizer (sync_dir) и дельта-синхронизации файлов."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from uniconn import Connection, Result, SyncConnection, SyncResult


@pytest.mark.asyncio
async def test_sync_dir_incremental_exclude_delete_and_dry_run(tmp_path: Path) -> None:
    """sync_dir передаёт только изменившиеся файлы, учитывает exclude и удаляет лишние при delete=True."""
    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    (src / "sub").mkdir()
    (src / ".git").mkdir()

    (src / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (src / "sub" / "worker.py").write_text("x = 1\n", encoding="utf-8")
    (src / "ignored.pyc").write_bytes(b"\x00\x01")
    (src / ".git" / "config").write_text("gitdata", encoding="utf-8")

    async with Connection.from_uri("local://") as conn:
        dry_res = await conn.files.sync_dir(
            src, dst, exclude=["*.pyc", ".git"], dry_run=True
        )
        assert dry_res.dry_run is True
        assert sorted(dry_res.uploaded) == ["app.py", "sub/worker.py"]
        assert not dst.exists()

        res1 = await conn.files.sync_dir(src, dst, exclude=["*.pyc", ".git"])
        assert isinstance(res1, SyncResult)
        assert sorted(res1.uploaded) == ["app.py", "sub/worker.py"]
        assert res1.skipped == []
        assert res1.deleted == []
        assert (dst / "app.py").read_text(encoding="utf-8") == "print('v1')\n"
        assert not (dst / "ignored.pyc").exists()
        assert not (dst / ".git").exists()

        res2 = await conn.files.sync_dir(src, dst, exclude=["*.pyc", ".git"])
        assert res2.uploaded == []
        assert sorted(res2.skipped) == ["app.py", "sub/worker.py"]

        (src / "app.py").write_text("print('v2_updated')\n", encoding="utf-8")
        future_mtime = (dst / "app.py").stat().st_mtime + 10.0
        os.utime(src / "app.py", (future_mtime, future_mtime))
        (dst / "orphan.txt").write_text("remove me", encoding="utf-8")

        res3 = await conn.files.sync_dir(
            src, dst, delete=True, exclude=["*.pyc", ".git"]
        )
        assert res3.uploaded == ["app.py"]
        assert res3.skipped == ["sub/worker.py"]
        assert res3.deleted == ["orphan.txt"]
        assert not (dst / "orphan.txt").exists()
        assert (dst / "app.py").read_text(encoding="utf-8") == "print('v2_updated')\n"


@pytest.mark.asyncio
async def test_sync_dir_delete_prunes_stale_empty_directories(tmp_path: Path) -> None:
    """sync_dir(delete=True) удаляет устаревшие пустые поддиректории на удалённой стороне."""
    src_dir = tmp_path / "src"
    dst_dir = tmp_path / "dst"
    src_dir.mkdir()
    dst_dir.mkdir()
    (src_dir / "keep.txt").write_text("ok", encoding="utf-8")
    (dst_dir / "keep.txt").write_text("ok", encoding="utf-8")
    stale_dir = dst_dir / "old_nested" / "sub"
    stale_dir.mkdir(parents=True)
    (stale_dir / "dead.txt").write_text("dead", encoding="utf-8")

    async with Connection.from_uri("local://") as conn:
        res = await conn.files.sync_dir(src_dir, dst_dir, delete=True)
        assert "old_nested/sub/dead.txt" in res.deleted
        assert not (dst_dir / "old_nested" / "sub").exists()
        assert not (dst_dir / "old_nested").exists()


class TestChecksumProgressAndSync:
    """Тесты кроссплатформенного checksum, progress_callback и расширений sync_dir."""

    def test_build_checksum_command_and_extract_digest_variants(self) -> None:
        from uniconn.services.files import (
            _build_checksum_command,
            _extract_checksum_digest,
        )

        posix_sha256 = _build_checksum_command("/etc/hosts", "sha256")
        assert "sha256sum" in posix_sha256
        assert "shasum -a 256" in posix_sha256
        assert "openssl dgst -sha256" in posix_sha256

        posix_md5 = _build_checksum_command("/etc/hosts", "md5")
        assert "md5sum" in posix_md5
        assert "md5 -q" in posix_md5

        win_cmd = _build_checksum_command("C:\\app\\config.json", "sha256", os_family="Windows")
        assert "certutil -hashfile" in win_cmd
        assert "SHA256" in win_cmd

        gnu_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assert (
            _extract_checksum_digest(f"{gnu_digest}  /etc/hosts\n", "sha256")
            == gnu_digest
        )
        assert (
            _extract_checksum_digest(f"SHA2-256(/etc/hosts)= {gnu_digest}\n", "sha256")
            == gnu_digest
        )
        spaced = " ".join(gnu_digest[i : i + 2] for i in range(0, len(gnu_digest), 2))
        certutil_out = (
            "SHA256 hash of C:\\app\\config.json:\n"
            f"{spaced}\n"
            "CertUtil: -hashfile command completed successfully.\n"
        )
        assert _extract_checksum_digest(certutil_out, "sha256") == gnu_digest

    @pytest.mark.asyncio
    async def test_remote_checksum_uses_cached_windows_os_family(self) -> None:
        from uniconn.services.facts_models import HostFacts

        conn = Connection.from_uri("ssh://win-admin@10.0.0.50")
        conn._facts_collector.cached = HostFacts(os_family="Windows", hostname="win-50")
        digest = "a" * 64
        conn.run = AsyncMock(  # type: ignore[method-assign]
            return_value=Result(
                exit_code=0,
                stdout=f"SHA256 hash of C:\\test.txt:\n{digest}\nCertUtil: ok\n",
                stderr="",
                duration=0.05,
                command="certutil",
            )
        )
        res = await conn.files.checksum("C:\\test.txt", algorithm="sha256")
        assert res == digest
        called_cmd = conn.run.call_args.args[0]
        assert "certutil -hashfile" in called_cmd

    @pytest.mark.asyncio
    async def test_upload_and_download_progress_callback_local_and_sftp(
        self, tmp_path: Path
    ) -> None:
        from uniconn.transports.ssh.sftp import SFTPClientAdapter

        src_file = tmp_path / "source.bin"
        src_file.write_bytes(b"0123456789abcdef")
        dst_file = tmp_path / "dest.bin"
        back_file = tmp_path / "back.bin"

        up_events: list[tuple[int, int]] = []
        down_events: list[tuple[int, int]] = []

        async with Connection.from_uri("local://") as conn:
            await conn.files.upload(
                src_file,
                dst_file,
                verify=True,
                progress_callback=lambda done, total: up_events.append((done, total)),
            )
            await conn.files.download(
                dst_file,
                back_file,
                verify=True,
                progress_callback=lambda done, total: down_events.append((done, total)),
            )

        assert up_events == [(16, 16)]
        assert down_events == [(16, 16)]
        assert back_file.read_bytes() == b"0123456789abcdef"

        sftp = MagicMock()

        async def _fake_put(lpath: str, rpath: str, **kwargs):
            handler = kwargs.get("progress_handler")
            if handler is not None:
                handler(b"src", b"dst", 50, 100)
                handler(b"src", b"dst", 100, 100)

        sftp.put = AsyncMock(side_effect=_fake_put)
        sftp_cm = MagicMock()
        sftp_cm.__aenter__ = AsyncMock(return_value=sftp)
        sftp_cm.__aexit__ = AsyncMock(return_value=None)
        raw_conn = MagicMock()
        raw_conn.start_sftp_client = MagicMock(return_value=sftp_cm)

        fake_transport = MagicMock(_connected=True, _conn=raw_conn)
        adapter = SFTPClientAdapter(fake_transport)
        sftp_events: list[tuple[int, int]] = []
        await adapter.upload(
            MagicMock(),
            str(src_file),
            "/remote/dest.bin",
            progress_callback=lambda b, t: sftp_events.append((b, t)),
        )
        assert sftp_events == [(50, 100), (100, 100)]

    @pytest.mark.asyncio
    async def test_sync_dir_checksum_check_and_preserve_permissions(
        self, tmp_path: Path
    ) -> None:
        src_dir = tmp_path / "src_sync"
        dst_dir = tmp_path / "dst_sync"
        src_dir.mkdir()
        dst_dir.mkdir()

        script_src = src_dir / "run.sh"
        script_src.write_text("#!/bin/sh\necho v1\n", encoding="utf-8")
        os.chmod(script_src, 0o755)

        script_dst = dst_dir / "run.sh"
        script_dst.write_text("#!/bin/sh\necho v2\n", encoding="utf-8")
        os.chmod(script_dst, 0o600)
        os.utime(script_src, (1_700_000_000, 1_700_000_000))
        os.utime(script_dst, (1_700_000_100, 1_700_000_100))

        async with Connection.from_uri("local://") as conn:
            res_fast = await conn.files.sync_dir(
                src_dir,
                dst_dir,
                checksum_check=False,
                preserve_permissions=True,
            )
            assert res_fast.skipped == ["run.sh"]
            if sys.platform != "win32":
                assert (script_dst.stat().st_mode & 0o777) == 0o755
            assert script_dst.read_text(encoding="utf-8") == "#!/bin/sh\necho v2\n"

            res_hash = await conn.files.sync_dir(
                src_dir,
                dst_dir,
                checksum_check=True,
                preserve_permissions=True,
            )
            assert res_hash.uploaded == ["run.sh"]
            assert script_dst.read_text(encoding="utf-8") == "#!/bin/sh\necho v1\n"


class TestAtomicWriteAndWorkerSync:
    """Тесты атомарной записи, sudo-стейджинга, пакетного _op_sync_scan и exclude в sync_dir."""

    @pytest.mark.asyncio
    async def test_write_file_atomic_sudo_and_permission_fallback(self, tmp_path: Path) -> None:
        """write_file(..., atomic=True, sudo=True) использует временный стейджинг и sudo mv -f."""
        conn = Connection.from_uri("ssh://app-node")
        conn._transport._connected = True
        staged_writes: list[tuple[str, str | bytes]] = []
        moved_cmds: list[tuple[str, bool]] = []

        async def fake_write(path: str, content: str | bytes, mode=None, encoding="utf-8"):
            if path.startswith("/etc/"):
                raise PermissionError("Permission denied: /etc")
            staged_writes.append((path, content))

        async def fake_run(cmd: str, **kwargs):
            moved_cmds.append((cmd, bool(kwargs.get("sudo"))))
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd, host="app-node")

        conn._transport.write_file = AsyncMock(side_effect=fake_write)  # type: ignore[method-assign]
        conn._create_temp_dir = AsyncMock(return_value="/tmp/uniconn-stage-1")  # type: ignore[method-assign]
        conn._remove_temp_dir = AsyncMock(return_value=None)  # type: ignore[method-assign]
        conn.run = AsyncMock(side_effect=fake_run)  # type: ignore[method-assign]

        await conn.files.write_file("/etc/nginx/nginx.conf", "worker_processes auto;\n", atomic=True, sudo=True, mode=0o640)
        assert len(staged_writes) == 1
        assert staged_writes[0][0].startswith("/tmp/uniconn-stage-1/")
        assert any("mv -f" in cmd and is_sudo for cmd, is_sudo in moved_cmds)
        assert any("chmod 640" in cmd and is_sudo for cmd, is_sudo in moved_cmds)

    @pytest.mark.asyncio
    async def test_sync_dir_uses_batch_python_worker_scan_and_delete(self, tmp_path: Path) -> None:
        """sync_dir на Local/SSH использует пакетный _op_sync_scan воркера для хешей, mkdir и удаления лишних файлов."""
        local_dir = tmp_path / "src_bundle"
        local_dir.mkdir()
        (local_dir / "sub" / "nested").mkdir(parents=True)
        (local_dir / "root.txt").write_text("root-v1", encoding="utf-8")
        (local_dir / "sub" / "nested" / "app.py").write_text("print('hi')\n", encoding="utf-8")

        remote_dir = tmp_path / "dst_bundle"
        remote_dir.mkdir()
        (remote_dir / "stale.old").write_text("obsolete", encoding="utf-8")

        async with Connection.from_uri("local://") as conn:
            res1 = await conn.files.sync_dir(
                local_dir,
                remote_dir,
                delete=True,
                checksum_check=True,
            )
            assert res1.ok
            assert len(res1.uploaded) == 2
            assert len(res1.deleted) == 1
            assert not (remote_dir / "stale.old").exists()
            assert (remote_dir / "sub" / "nested" / "app.py").read_text(encoding="utf-8") == "print('hi')\n"

            res2 = await conn.files.sync_dir(
                local_dir,
                remote_dir,
                delete=True,
                checksum_check=True,
            )
            assert res2.ok
            assert len(res2.uploaded) == 0
            assert len(res2.unchanged) == 2

    @pytest.mark.asyncio
    async def test_sync_dir_worker_respects_exclude_patterns(self, tmp_path: Path) -> None:
        """sync_dir передаёт exclude в _op_sync_scan и не удаляет исключённые файлы/директории."""
        local_dir = tmp_path / "src_excl"
        local_dir.mkdir()
        (local_dir / ".git").mkdir()
        (local_dir / ".git" / "HEAD").write_text("ref: main", encoding="utf-8")
        (local_dir / "keep.txt").write_text("v2", encoding="utf-8")

        remote_dir = tmp_path / "dst_excl"
        remote_dir.mkdir()
        (remote_dir / ".git" / "objects").mkdir(parents=True)
        (remote_dir / ".git" / "objects" / "abc").write_text("obj", encoding="utf-8")
        (remote_dir / "debug.log").write_text("remote-log", encoding="utf-8")
        (remote_dir / "keep.txt").write_text("v1", encoding="utf-8")

        async with Connection.from_uri("local://") as conn:
            res = await conn.files.sync_dir(
                local_dir,
                remote_dir,
                exclude=[".git", "*.log"],
                delete=True,
                checksum_check=True,
            )
            assert res.ok
            assert res.uploaded == ["keep.txt"]
            assert res.deleted == []
            assert (remote_dir / ".git" / "objects" / "abc").exists()
            assert (remote_dir / "debug.log").exists()
            assert (remote_dir / "keep.txt").read_text(encoding="utf-8") == "v2"

    @pytest.mark.asyncio
    async def test_write_file_atomic_cleans_staging_and_filters_non_permission_errors(self) -> None:
        """atomic=True удаляет staging-файл при сбое и не делает sudo-fallback для не-permission ошибок."""
        from uniconn.exceptions import ConnectionError as UniconnConnectionError
        from uniconn.exceptions import ExecutionError

        conn = Connection.from_dict(
            {
                "transport": "ssh",
                "host": "app-node",
                "options": {"sudo_password": "secret"},
            }
        )
        conn._transport._connected = True
        removed_paths: list[str] = []
        moved_cmds: list[tuple[str, bool]] = []

        async def track_remove(path: str) -> None:
            removed_paths.append(path)

        conn._transport.remove_file = AsyncMock(side_effect=track_remove)  # type: ignore[method-assign]
        conn._create_temp_dir = AsyncMock(return_value="/tmp/stage-dir")  # type: ignore[method-assign]
        conn._remove_temp_dir = AsyncMock(return_value=None)  # type: ignore[method-assign]

        async def fail_mv_perm(cmd: str, **kwargs):
            moved_cmds.append((cmd, bool(kwargs.get("sudo"))))
            if cmd.startswith("mv -f"):
                raise ExecutionError(
                    "mv failed",
                    command=cmd,
                    exit_code=1,
                    stderr="mv: cannot move: Permission denied",
                )
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd, host="app-node")

        conn._transport.write_file = AsyncMock(return_value=None)  # type: ignore[method-assign]
        conn.run = AsyncMock(side_effect=fail_mv_perm)  # type: ignore[method-assign]

        with pytest.raises(ExecutionError, match="mv failed"):
            await conn.files.write_file("/etc/test.conf", "hello", atomic=True)
        assert len(removed_paths) == 1
        assert not any(is_sudo for _, is_sudo in moved_cmds)

        removed_paths.clear()
        moved_cmds.clear()

        async def fail_mv_disk(cmd: str, **kwargs):
            moved_cmds.append((cmd, bool(kwargs.get("sudo"))))
            raise ExecutionError(
                "mv failed",
                command=cmd,
                exit_code=1,
                stderr="mv: No space left on device",
            )

        conn.run = AsyncMock(side_effect=fail_mv_disk)  # type: ignore[method-assign]
        with pytest.raises(ExecutionError, match="mv failed"):
            await conn.files.write_file("/etc/test.conf", "hello", atomic=True)
        assert len(removed_paths) == 1
        assert not any(is_sudo for _, is_sudo in moved_cmds)

        removed_paths.clear()
        moved_cmds.clear()

        async def write_with_chained_perm(path: str, content: bytes, mode=None):
            if path.startswith("/etc/"):
                raise UniconnConnectionError("SFTP write failed") from PermissionError("Permission denied")

        async def ok_run(cmd: str, **kwargs):
            moved_cmds.append((cmd, bool(kwargs.get("sudo"))))
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd, host="app-node")

        conn._transport.write_file = AsyncMock(side_effect=write_with_chained_perm)  # type: ignore[method-assign]
        conn.run = AsyncMock(side_effect=ok_run)  # type: ignore[method-assign]
        with pytest.raises(UniconnConnectionError, match="SFTP write failed"):
            await conn.files.write_file("/etc/test.conf", "hello", atomic=True)
        assert not any(is_sudo for _, is_sudo in moved_cmds)

        moved_cmds.clear()
        await conn.files.write_file("/etc/test.conf", "hello", atomic=True, sudo=True)
        assert any(
            is_sudo and "umask 077" in cmd and "cp --" in cmd and "chown 0:0" in cmd and "mv -f" in cmd
            for cmd, is_sudo in moved_cmds
        )

    @pytest.mark.asyncio
    async def test_sync_dir_walk_remote_skips_symlink_directory_recursion(self, tmp_path: Path) -> None:
        """DirectorySynchronizer._walk_remote не переходит вглубь симлинков на директории при delete=True."""
        local_dir = tmp_path / "src_sym"
        local_dir.mkdir()
        (local_dir / "keep.txt").write_text("v1", encoding="utf-8")

        conn = Connection.from_uri("ssh://user@app-node")
        conn._transport._connected = True
        conn._python_worker = None
        removed_paths: list[str] = []

        async def fake_exists(path: str) -> bool:
            return path == "/remote"

        async def fake_listdir(path: str) -> list[str]:
            if path == "/remote":
                return ["sym_dir", "keep.txt"]
            raise AssertionError(f"Should not recurse into symlink dir: {path}")

        async def fake_stat(path: str) -> dict[str, Any]:
            if path == "/remote/sym_dir":
                return {"size": 0, "is_dir": True, "is_file": False, "is_symlink": True, "mtime": 1.0}
            return {"size": 2, "is_dir": False, "is_file": True, "is_symlink": False, "mtime": 1.0}

        async def fake_remove(path: str) -> None:
            removed_paths.append(path)

        conn._transport.exists = AsyncMock(side_effect=fake_exists)  # type: ignore[method-assign]
        conn._transport.mkdir = AsyncMock()  # type: ignore[method-assign]
        conn._transport.upload = AsyncMock()  # type: ignore[method-assign]
        conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        conn._transport.listdir = AsyncMock(side_effect=fake_listdir)  # type: ignore[method-assign]
        conn._transport.stat = AsyncMock(side_effect=fake_stat)  # type: ignore[method-assign]
        conn._transport.remove_file = AsyncMock(side_effect=fake_remove)  # type: ignore[method-assign]

        res = await conn.files.sync_dir(local_dir, "/remote", delete=True, checksum_check=False)
        assert res.deleted == ["sym_dir"]
        assert removed_paths == ["/remote/sym_dir"]


class TestStreamingChecksumAndSyncDirArchive:
    """Тесты потокового fallback checksum() и пакетной tar-синхронизации в sync_dir."""

    @pytest.mark.asyncio
    async def test_checksum_fallback_streams_via_iter_file_chunks_without_read_file(self) -> None:
        import hashlib

        conn = Connection.from_uri("ssh://user@app-node")
        conn._transport._connected = True
        conn._python_worker = None
        payload_chunks = [b"hello-", b"streaming-", b"checksum!"]
        expected = hashlib.sha256(b"".join(payload_chunks)).hexdigest().lower()

        conn.run = AsyncMock(  # type: ignore[method-assign]
            return_value=Result(
                exit_code=127,
                stdout="",
                stderr="not found",
                duration=0.01,
                command="sha256sum",
                host="app-node",
            )
        )

        async def _fake_iter_chunks(remote_path: str, chunk_size: int = 65536):
            for c in payload_chunks:
                yield c

        conn._transport.iter_file_chunks = _fake_iter_chunks  # type: ignore[method-assign]
        conn._transport.read_file = AsyncMock(  # type: ignore[method-assign]
            side_effect=AssertionError("read_file() must not be called when iter_file_chunks is available")
        )

        digest = await conn.files.checksum("/var/data/large.bin", algorithm="sha256")
        assert digest == expected
        conn._transport.read_file.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_sync_dir_auto_archive_tar_gz_on_threshold_and_extracts_valid_archive(
        self, tmp_path: Path
    ) -> None:
        import tarfile

        local_dir = tmp_path / "src_many"
        (local_dir / "nested").mkdir(parents=True)
        for idx in range(12):
            sub = local_dir / ("nested" if idx % 2 == 0 else "")
            f = sub / f"item_{idx}.txt"
            f.write_text(f"payload-{idx}\n", encoding="utf-8")

        remote_extract_dir = tmp_path / "extracted_remote"
        remote_extract_dir.mkdir()

        conn = Connection.from_uri("ssh://deploy@app-node")
        conn._transport._connected = True
        conn._python_worker = None

        staged_dir = tmp_path / "remote_stage"
        staged_dir.mkdir()
        conn._create_temp_dir = AsyncMock(return_value=str(staged_dir))  # type: ignore[method-assign]
        conn._remove_temp_dir = AsyncMock(return_value=None)  # type: ignore[method-assign]

        uploaded_archives: list[tuple[str, str]] = []
        run_cmds: list[str] = []

        async def _fake_upload(local_p: str, remote_p: str, **kwargs: Any) -> None:
            uploaded_archives.append((local_p, remote_p))
            archive_copy = Path(remote_p)
            archive_copy.write_bytes(Path(local_p).read_bytes())

        async def _fake_run(cmd: str, **kwargs: Any) -> Result:
            run_cmds.append(cmd)
            if "command -v tar" in cmd:
                return Result(exit_code=0, stdout=":gz:tar\n", stderr="", duration=0.01, command=cmd)
            if "gzip -dc" in cmd and "tar " in cmd:
                arch_file = next(staged_dir.glob("*.tar.gz"))
                with tarfile.open(arch_file, mode="r:gz") as tf:
                    if hasattr(tarfile, "data_filter"):
                        tf.extractall(remote_extract_dir, filter="data")
                    else:
                        tf.extractall(remote_extract_dir)
                return Result(exit_code=0, stdout="", stderr="", duration=0.02, command=cmd)
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd)

        conn._transport.exists = AsyncMock(return_value=False)  # type: ignore[method-assign]
        conn._transport.mkdir = AsyncMock()  # type: ignore[method-assign]
        conn._transport.upload = AsyncMock(side_effect=_fake_upload)  # type: ignore[method-assign]
        conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        conn.run = AsyncMock(side_effect=_fake_run)  # type: ignore[method-assign]

        res = await conn.files.sync_dir(
            local_dir,
            "/var/www/app",
            preserve_permissions=True,
        )
        assert len(res.uploaded) == 12
        assert len(uploaded_archives) == 1
        assert uploaded_archives[0][1].endswith(".tar.gz")
        conn._transport.write_file.assert_not_awaited()
        assert any("-xpf" in c and "gzip -dc" in c for c in run_cmds)

        for idx in range(12):
            sub_rel = "nested" if idx % 2 == 0 else "."
            assert (remote_extract_dir / sub_rel / f"item_{idx}.txt").read_text(
                encoding="utf-8"
            ) == f"payload-{idx}\n"

    @pytest.mark.asyncio
    async def test_sync_dir_auto_below_threshold_uses_per_file_and_skips_probe(
        self, tmp_path: Path
    ) -> None:
        local_dir = tmp_path / "src_small"
        local_dir.mkdir()
        for idx in range(3):
            (local_dir / f"f{idx}.txt").write_text(f"v{idx}", encoding="utf-8")

        conn = Connection.from_uri("ssh://deploy@app-node")
        conn._transport._connected = True
        conn._python_worker = None
        conn._transport.exists = AsyncMock(return_value=False)  # type: ignore[method-assign]
        conn._transport.mkdir = AsyncMock()  # type: ignore[method-assign]
        conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        conn._transport.upload = AsyncMock()  # type: ignore[method-assign]
        conn.run = AsyncMock()  # type: ignore[method-assign]

        res = await conn.files.sync_dir(local_dir, "/var/www/small")
        assert len(res.uploaded) == 3
        assert conn._transport.write_file.await_count == 3
        conn.run.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_sync_dir_archive_fallback_when_remote_lacks_tar_or_extract_fails(
        self, tmp_path: Path
    ) -> None:
        local_dir = tmp_path / "src_fb"
        local_dir.mkdir()
        (local_dir / "a.txt").write_text("aaa", encoding="utf-8")
        (local_dir / "b.txt").write_text("bbb", encoding="utf-8")

        conn = Connection.from_uri("ssh://deploy@app-node")
        conn._transport._connected = True
        conn._python_worker = None
        conn._transport.exists = AsyncMock(return_value=False)  # type: ignore[method-assign]
        conn._transport.mkdir = AsyncMock()  # type: ignore[method-assign]
        conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        conn._transport.upload = AsyncMock()  # type: ignore[method-assign]

        conn.run = AsyncMock(  # type: ignore[method-assign]
            return_value=Result(exit_code=0, stdout="none\n", stderr="", duration=0.01, command="probe")
        )
        res1 = await conn.files.sync_dir(local_dir, "/remote/app", archive="tar.gz")
        assert res1.uploaded == ["a.txt", "b.txt"]
        assert conn._transport.write_file.await_count == 2
        conn._transport.upload.assert_not_awaited()

        from uniconn.exceptions import ExecutionError

        conn._transport.write_file.reset_mock()
        conn._transport.upload.reset_mock()
        conn._create_temp_dir = AsyncMock(return_value="/tmp/stage-fb")  # type: ignore[method-assign]
        conn._remove_temp_dir = AsyncMock(return_value=None)  # type: ignore[method-assign]

        async def _fail_extract(cmd: str, **kwargs: Any) -> Result:
            if "command -v tar" in cmd:
                return Result(exit_code=0, stdout=":gz:tar\n", stderr="", duration=0.01, command=cmd)
            raise ExecutionError("tar failed", command=cmd, exit_code=2, stderr="invalid flag")

        conn.run = AsyncMock(side_effect=_fail_extract)  # type: ignore[method-assign]
        res2 = await conn.files.sync_dir(
            local_dir,
            "/remote/app",
            archive="auto",
            archive_threshold=2,
        )
        assert res2.uploaded == ["a.txt", "b.txt"]
        assert conn._transport.upload.await_count == 1
        assert conn._transport.write_file.await_count == 2

    @pytest.mark.asyncio
    async def test_sync_dir_zst_optional_dependency_and_mocked_zstd_stream(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import io
        import types

        import uniconn.services._dir_sync as dir_sync_mod
        from uniconn.exceptions import OptionalDependencyError

        local_dir = tmp_path / "src_zst"
        local_dir.mkdir()
        (local_dir / "one.txt").write_text("zst-content", encoding="utf-8")

        conn = Connection.from_uri("ssh://deploy@app-node")
        conn._transport._connected = True
        conn._python_worker = None
        conn._transport.exists = AsyncMock(return_value=False)  # type: ignore[method-assign]
        conn._transport.mkdir = AsyncMock()  # type: ignore[method-assign]
        conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        conn._transport.upload = AsyncMock()  # type: ignore[method-assign]

        monkeypatch.setattr(dir_sync_mod, "_detect_local_zstd_backend", lambda: None)
        with pytest.raises(OptionalDependencyError, match="zstandard"):
            await conn.files.sync_dir(local_dir, "/remote/zst", archive="tar.zst")

        class _FakeWriter(io.RawIOBase):
            def __init__(self, target_fp: Any) -> None:
                self._target = target_fp

            def writable(self) -> bool:
                return True

            def write(self, b: Any) -> int:
                data = bytes(b)
                self._target.write(data)
                return len(data)

        class _FakeZstdCompressor:
            def __init__(self, level: int = 3) -> None:
                self.level = level

            def stream_writer(self, raw_fp: Any, closefd: bool = False):
                from contextlib import nullcontext

                return nullcontext(_FakeWriter(raw_fp))

        fake_zstd_mod = types.SimpleNamespace(ZstdCompressor=_FakeZstdCompressor)
        monkeypatch.setitem(sys.modules, "zstandard", fake_zstd_mod)
        monkeypatch.setattr(dir_sync_mod, "_detect_local_zstd_backend", lambda: "zstandard")

        conn._create_temp_dir = AsyncMock(return_value="/tmp/stage-zst")  # type: ignore[method-assign]
        conn._remove_temp_dir = AsyncMock(return_value=None)  # type: ignore[method-assign]
        cmds: list[str] = []

        async def _zst_run(cmd: str, **kwargs: Any) -> Result:
            cmds.append(cmd)
            if "command -v tar" in cmd:
                return Result(exit_code=0, stdout="zst:gz:tar\n", stderr="", duration=0.01, command=cmd)
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd)

        conn.run = AsyncMock(side_effect=_zst_run)  # type: ignore[method-assign]
        res = await conn.files.sync_dir(local_dir, "/remote/zst", archive="tar.zst")
        assert res.uploaded == ["one.txt"]
        assert conn._transport.upload.call_args.args[1].endswith(".tar.zst")
        assert any("zstd -dc" in c and "tar -xf -" in c for c in cmds)

    @pytest.mark.asyncio
    async def test_sync_dir_archive_skips_windows_and_validates_rel_paths(
        self, tmp_path: Path
    ) -> None:
        from uniconn.services._dir_sync import _validate_archive_rel_path
        from uniconn.services.facts_models import HostFacts

        for bad in ("", "/etc/passwd", "../escape.txt", "a/../../b", "./.."):
            with pytest.raises(ValueError):
                _validate_archive_rel_path(bad)
        assert _validate_archive_rel_path("./sub/file.txt") == "sub/file.txt"
        assert _validate_archive_rel_path("./.env") == ".env"
        assert _validate_archive_rel_path("./.git/config") == ".git/config"

        local_dir = tmp_path / "src_win"
        local_dir.mkdir()
        (local_dir / "cfg.ini").write_text("[app]\n", encoding="utf-8")

        ssh_win_conn = Connection.from_uri("ssh://admin@win-host")
        ssh_win_conn._facts_collector.cached = HostFacts(os_family="Windows", hostname="win-host")
        ssh_win_conn._transport._connected = True
        ssh_win_conn._python_worker = None
        ssh_win_conn._transport.exists = AsyncMock(return_value=False)  # type: ignore[method-assign]
        ssh_win_conn._transport.mkdir = AsyncMock()  # type: ignore[method-assign]
        ssh_win_conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        ssh_win_conn.run = AsyncMock()  # type: ignore[method-assign]

        res = await ssh_win_conn.files.sync_dir(
            local_dir,
            "C:\\App",
            archive="auto",
            archive_threshold=1,
        )
        assert res.uploaded == ["cfg.ini"]
        ssh_win_conn._transport.write_file.assert_awaited_once()
        ssh_win_conn.run.assert_not_awaited()

        with patch("uniconn.transports._winrm.winrm", MagicMock()):
            win_conn = Connection.from_uri("winrm://admin:pass@win-host")
            win_conn._transport._connected = True
            win_conn._transport.exists = AsyncMock(return_value=False)  # type: ignore[method-assign]
            win_conn._transport.mkdir = AsyncMock()  # type: ignore[method-assign]
            win_conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
            win_conn.run = AsyncMock()  # type: ignore[method-assign]

            res2 = await win_conn.files.sync_dir(
                local_dir,
                "C:\\App",
                archive="auto",
                archive_threshold=1,
            )
            assert res2.uploaded == ["cfg.ini"]
            win_conn._transport.write_file.assert_awaited_once()
            win_conn.run.assert_not_awaited()

    def test_sync_connection_and_cli_archive_option(self, tmp_path: Path) -> None:
        src_dir = tmp_path / "sync_src"
        dst_dir = tmp_path / "sync_dst"
        src_dir.mkdir()
        dst_dir.mkdir()
        (src_dir / "hello.txt").write_text("sync-parity", encoding="utf-8")

        with SyncConnection.from_uri("local://") as sconn:
            res = sconn.files.sync_dir(src_dir, dst_dir, archive="none", archive_threshold=5)
            assert res.uploaded == ["hello.txt"]
            assert (dst_dir / "hello.txt").read_text(encoding="utf-8") == "sync-parity"

        with SyncConnection.from_uri("local://") as sconn:
            with pytest.raises(ValueError, match="Unsupported archive mode"):
                sconn.files.sync_dir(src_dir, dst_dir, archive="rar")  # type: ignore[arg-type]
            with pytest.raises(ValueError, match="archive_threshold"):
                sconn.files.sync_dir(src_dir, dst_dir, archive_threshold=0)

    @pytest.mark.asyncio
    async def test_sync_dir_archive_decompressor_error_marker_triggers_fallback(
        self, tmp_path: Path
    ) -> None:
        """Ошибка декомпрессора в пайплайне фиксируется маркерным файлом и запускает fallback."""
        import asyncio
        import shutil
        import subprocess

        from uniconn.exceptions import ExecutionError
        from uniconn.services._dir_sync import _build_archive_extract_command

        cmd_zst = _build_archive_extract_command(
            q_dst="'/var/www/app'",
            q_arch="'/tmp/s/uniconn_sync.tar.zst'",
            q_fail="'/tmp/s/uniconn_decomp.fail'",
            codec="zst",
            remote_caps={"tar", "zst"},
            preserve_permissions=False,
        )
        assert "zstd -dc '/tmp/s/uniconn_sync.tar.zst'" in cmd_zst
        assert "| tar -xf - -C '/var/www/app'" in cmd_zst
        assert "[ ! -f '/tmp/s/uniconn_decomp.fail' ]" in cmd_zst

        sh_bin = shutil.which("sh")
        if sh_bin is not None and sys.platform != "win32":
            fail_file = tmp_path / "decomp.fail"
            dst = tmp_path / "out"
            shell_cmd = (
                f"rm -f -- '{fail_file}' && mkdir -p -- '{dst}' && "
                f"(false || {{ rc=$?; [ \"$rc\" -ne 141 ] && : > '{fail_file}'; exit \"$rc\"; }}) "
                f"| true && [ ! -f '{fail_file}' ]"
            )
            proc = await asyncio.to_thread(subprocess.run, [sh_bin, "-c", shell_cmd], check=False)
            assert proc.returncode != 0
            assert fail_file.exists()

        local_dir = tmp_path / "src_fallback"
        local_dir.mkdir()
        (local_dir / "a.txt").write_text("payload", encoding="utf-8")

        conn = Connection.from_uri("ssh://deploy@app-node")
        conn._transport._connected = True
        conn._python_worker = None
        conn._transport.exists = AsyncMock(return_value=False)  # type: ignore[method-assign]
        conn._transport.mkdir = AsyncMock()  # type: ignore[method-assign]
        conn._transport.upload = AsyncMock()  # type: ignore[method-assign]
        conn._transport.write_file = AsyncMock()  # type: ignore[method-assign]
        conn._create_temp_dir = AsyncMock(return_value=str(tmp_path / "stage"))  # type: ignore[method-assign]
        conn._remove_temp_dir = AsyncMock(return_value=None)  # type: ignore[method-assign]
        (tmp_path / "stage").mkdir(exist_ok=True)

        async def _failing_extract_run(cmd: str, **kwargs: Any) -> Result:
            if "command -v tar" in cmd:
                return Result(exit_code=0, stdout=":gz:tar\n", stderr="", duration=0.01, command=cmd)
            if "uniconn_decomp.fail" in cmd:
                raise ExecutionError("decompressor marker failed", command=cmd, exit_code=1)
            return Result(exit_code=0, stdout="", stderr="", duration=0.01, command=cmd)

        conn.run = AsyncMock(side_effect=_failing_extract_run)  # type: ignore[method-assign]
        res = await conn.files.sync_dir(
            local_dir,
            "/remote/app",
            archive="auto",
            archive_threshold=1,
        )
        assert res.uploaded == ["a.txt"]
        conn._transport.write_file.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_dir_sync_atomic_write_and_file_template_use_to_thread(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """DirectorySynchronizer, local atomic write_file и файловые шаблоны выносят FS I/O в asyncio.to_thread."""
        import asyncio

        orig_to_thread = asyncio.to_thread
        thread_calls = 0

        async def _counting_to_thread(func, /, *args, **kwargs):
            nonlocal thread_calls
            thread_calls += 1
            return await orig_to_thread(func, *args, **kwargs)

        monkeypatch.setattr(asyncio, "to_thread", _counting_to_thread)

        src_dir = tmp_path / "to_thread_src"
        dst_dir = tmp_path / "to_thread_dst"
        src_dir.mkdir()
        (src_dir / "one.txt").write_text("alpha", encoding="utf-8")
        (src_dir / "two.txt").write_text("beta", encoding="utf-8")

        async with Connection.local() as conn:
            res = await conn.files.sync_dir(src_dir, dst_dir, archive="none")
            assert sorted(res.uploaded) == ["one.txt", "two.txt"]
            after_sync_calls = thread_calls
            assert after_sync_calls > 0

            atomic_target = tmp_path / "atomic_dir" / "conf.txt"
            await conn.files.write_file(str(atomic_target), "hello", atomic=True)
            assert atomic_target.read_text(encoding="utf-8") == "hello"
            assert thread_calls > after_sync_calls

            inline_out = tmp_path / "inline.cfg"
            before_inline = thread_calls
            await conn.files.write_template(str(inline_out), "k=$v", {"v": "1"})
            inline_delta = thread_calls - before_inline

            tpl_file = tmp_path / "tpl.txt"
            tpl_file.write_text("k=$v", encoding="utf-8")
            file_out = tmp_path / "from_file.cfg"
            before_file = thread_calls
            await conn.files.write_template(str(file_out), tpl_file, {"v": "2"}, allow_file_path=True)
            file_delta = thread_calls - before_file
            assert file_out.read_text(encoding="utf-8") == "k=2"
            assert file_delta >= inline_delta + 1


class TestFileSyncSymlinksAndChecksumFallback:
    """Тесты пропуска симлинков в _scan_local_tree и строгого checksum fallback."""

    def test_scan_local_tree_skips_symlink_files_and_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        src = tmp_path / "src"
        src.mkdir()
        (src / "real.txt").write_text("ok", encoding="utf-8")
        (src / "bad_link").write_text("target", encoding="utf-8")
        (src / "link_dir").mkdir()
        (src / "link_dir" / "inner.txt").write_text("hidden", encoding="utf-8")

        orig_scandir = os.scandir

        class _FakeEntry:
            def __init__(self, inner: os.DirEntry[str]) -> None:
                self._inner = inner
                self.name = inner.name
                self.path = inner.path

            def is_symlink(self) -> bool:
                if self.name in ("bad_link", "link_dir"):
                    return True
                return self._inner.is_symlink()

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                return self._inner.is_dir(follow_symlinks=follow_symlinks)

            def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
                return self._inner.stat(follow_symlinks=follow_symlinks)

        class _FakeScandirCtx:
            def __init__(self, path: str | os.PathLike[str]) -> None:
                self._ctx = orig_scandir(path)

            def __enter__(self) -> Any:
                it = self._ctx.__enter__()
                return (_FakeEntry(e) for e in it)

            def __exit__(self, *args: Any) -> Any:
                return self._ctx.__exit__(*args)

        monkeypatch.setattr(os, "scandir", lambda p: _FakeScandirCtx(p))

        conn = Connection.from_uri("local://")
        files_map, dirs_set = conn.files._synchronizer._scan_local_tree(src, [], None)
        assert list(files_map.keys()) == ["real.txt"]
        assert "link_dir" not in dirs_set

    @pytest.mark.asyncio
    async def test_checksum_ignores_non_digest_exit0_stdout_and_streams_fallback(self) -> None:
        import hashlib

        conn = Connection.from_uri("ssh://ops@node")
        conn._transport._connected = True
        conn._python_worker = None
        data = b"verified-chunk"
        expected = hashlib.sha256(data).hexdigest().lower()

        conn.run = AsyncMock(  # type: ignore[method-assign]
            return_value=Result(
                exit_code=0,
                stdout="WARNING: sha256sum unavailable",
                stderr="",
                duration=0.01,
                command="sha256sum",
                host="node",
            )
        )

        async def fake_iter(path: str, chunk_size: int = 65536):
            _ = (path, chunk_size)
            yield data

        conn._transport.iter_file_chunks = fake_iter  # type: ignore[method-assign]
        digest = await conn.files.checksum("/opt/app.bin", algorithm="sha256")
        assert digest == expected


def test_windows_checksum_falls_back_to_encoded_command_on_metacharacters() -> None:
    """На Windows с метасимволами в пути checksum использует PowerShell EncodedCommand вместо certutil."""
    from uniconn.core._shell_quoting import has_cmd_metacharacters
    from uniconn.services._dir_sync import _build_checksum_command

    safe_cmd = _build_checksum_command("C:\\app\\config.json", "sha256", os_family="Windows")
    assert "certutil -hashfile" in safe_cmd

    unsafe_cmd = _build_checksum_command("C:\\app\\a&whoami.txt", "sha256", os_family="Windows")
    assert has_cmd_metacharacters("C:\\app\\a&whoami.txt")
    assert "-EncodedCommand" in unsafe_cmd
    assert "certutil" not in unsafe_cmd


@pytest.mark.asyncio
async def test_file_operations_respect_cd_dry_run_and_auto_connect(tmp_path: Path) -> None:
    """upload, download, chmod, stat и listdir учитывают conn.cd(), dry_run и ленивое подключение."""
    src_file = tmp_path / "source.txt"
    src_file.write_text("payload", encoding="utf-8")
    work_dir = tmp_path / "work"
    work_dir.mkdir()

    dry_conn = Connection.from_uri("local://", dry_run=True)
    with dry_conn.cd(work_dir):
        await dry_conn.files.upload(src_file, "dest.txt")
        await dry_conn.files.chmod(src_file, 0o600)
    assert not (work_dir / "dest.txt").exists()

    conn = Connection.from_uri("local://")
    assert not conn.transport.is_connected
    with conn.cd(work_dir):
        await conn.files.upload(src_file, "uploaded.txt")
        assert conn.transport.is_connected
        entries = await conn.files.listdir(".")
        assert "uploaded.txt" in entries
        st = await conn.files.stat("uploaded.txt")
        assert st["size"] == 7
        dl_target = tmp_path / "downloaded.txt"
        await conn.files.download("uploaded.txt", dl_target)
        assert dl_target.read_text(encoding="utf-8") == "payload"
    await conn.close()


def test_file_methods_accept_pathlib_path(tmp_path: Path) -> None:
    """Все файловые методы SyncConnection.files принимают объекты pathlib.Path."""
    target_file = tmp_path / "sample.txt"
    with Connection.from_uri("local://").to_sync() as conn:
        conn.files.write_file(target_file, "hello path")
        assert conn.files.exists(target_file)
        assert conn.files.read_file(target_file) == "hello path"
        stat_info = conn.files.stat(target_file)
        assert stat_info["size"] == 10
        assert "sample.txt" in conn.files.listdir(tmp_path)
        conn.files.chmod(target_file, 0o644)
        conn.files.remove_file(target_file)
        assert not conn.files.exists(target_file)


def test_scan_local_tree_scandir_excludes_and_skips_symlinks(tmp_path: Path) -> None:
    """_scan_local_tree на os.scandir() отсекает exclude-каталоги до обхода и пропускает симлинки."""
    from uniconn.services._dir_sync import DirectorySynchronizer

    src = tmp_path / "tree"
    (src / "sub" / "nested").mkdir(parents=True)
    (src / ".git" / "objects").mkdir(parents=True)
    (src / "keep.txt").write_text("ok", encoding="utf-8")
    (src / "skip.pyc").write_bytes(b"\x00")
    (src / "sub" / "nested" / "deep.py").write_text("x = 1\n", encoding="utf-8")
    (src / ".git" / "objects" / "abc").write_bytes(b"blob")

    # Проверяем, что excluded-директории даже не открываются через os.scandir
    real_scandir = os.scandir
    scanned_dirs: list[str] = []

    def spy_scandir(path: str) -> Any:
        scanned_dirs.append(Path(path).name)
        return real_scandir(path)

    conn = Connection.from_uri("local://")
    sync = DirectorySynchronizer(conn)
    patterns = [".git", "*.pyc"]
    compiled = sync._compile_exclude_regex(patterns)

    # Попытка создать симлинк (на Windows может требовать привилегий — пропускаем если OSError)
    link_target = tmp_path / "outside.txt"
    link_target.write_text("outside", encoding="utf-8")
    symlink_created = False
    try:
        (src / "link.txt").symlink_to(link_target)
        symlink_created = True
    except OSError:
        pass

    with patch("uniconn.services._dir_sync.os.scandir", side_effect=spy_scandir):
        local_files, local_rel_dirs = sync._scan_local_tree(src, patterns, compiled)

    assert sorted(local_files) == ["keep.txt", "sub/nested/deep.py"]
    assert local_rel_dirs == {"", "sub", "sub/nested"}
    assert ".git" not in scanned_dirs
    assert "objects" not in scanned_dirs
    if symlink_created:
        assert "link.txt" not in local_files
    assert local_files["keep.txt"][1] == 2
