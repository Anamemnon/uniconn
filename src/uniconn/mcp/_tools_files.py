# src/uniconn/mcp/_tools_files.py
"""Файловые MCP-инструменты (read_file, stat_path, checksum, write_file)."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import shlex
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal, cast

from .._logging import SecretMaskingFilter
from ..exceptions import (
    CapabilityNotSupportedError,
    ConnectionError,
    ExecutionError,
    FileTransferError,
    TimeoutError,
)
from ..security._risk_rules import build_unified_diff
from ..security.models import PolicyDecision
from ..security.risk import ActionRiskClassifier
from ..services.files import FileOperationsService
from ..transports.base import (
    BaseTransport,
    CommandTransport,
    FileCapableTransport,
    supports_capability,
)
from ._server_gates import MCPServerGatesMixin, _sanitize_json_value
from .models import MCPHostEntry, MCPSecurityPolicy

if TYPE_CHECKING:
    from .registry import MCPHostRegistry

_logger = logging.getLogger("uniconn.mcp.server")


def _has_overridden_read_file(conn: Any) -> bool:
    """Проверить, подменён ли ``conn.files.read_file`` моком или кастомной реализацией."""
    read_file_fn = getattr(conn.files, "read_file", None)
    return getattr(read_file_fn, "__func__", None) is not FileOperationsService.read_file


def _supports_native_streaming_read(conn: Any) -> bool:
    """Проверить, поддерживает ли транспорт нативное чанковое чтение (не ``BaseTransport.read_file`` fallback)."""
    if _has_overridden_read_file(conn):
        return False
    transport = getattr(conn, "transport", None)
    if transport is None or not supports_capability(transport, FileCapableTransport):
        return False
    iter_impl = getattr(type(transport), "iter_file_chunks", None)
    return (
        iter_impl is not None
        and iter_impl is not BaseTransport.iter_file_chunks
        and inspect.isasyncgenfunction(iter_impl)
    )


class MCPFileToolsMixin(MCPServerGatesMixin):
    """Миксин файловых MCP-инструментов (``read_file``, ``stat_path``, ``checksum``, ``write_file``)."""

    if TYPE_CHECKING:
        registry: MCPHostRegistry

        @property
        def policy(self) -> MCPSecurityPolicy: ...

    async def _read_bounded_prefix(
        self,
        conn: Any,
        entry: MCPHostEntry,
        path: str,
        limit: int,
        *,
        file_size: int | None,
        max_preload_bytes: int,
        allow_shell_fallback: bool = True,
    ) -> tuple[bytes, int, bool]:
        """Безопасно прочитать не более ``limit`` байт файла без полной буферизации больших файлов."""
        limit = max(1, int(limit))
        eff_path = conn.context.resolve_path(path)
        if _supports_native_streaming_read(conn):
            chunk_sz = min(max(limit + 1, 1024), 65536)
            buf = bytearray()
            stream = conn.transport.iter_file_chunks(eff_path, chunk_size=chunk_sz)
            try:
                async with contextlib.aclosing(stream):
                    async for chunk in stream:
                        if not chunk:
                            continue
                        needed = (limit + 1) - len(buf)
                        buf.extend(chunk[:needed])
                        if len(buf) > limit:
                            break
                truncated = len(buf) > limit or (file_size is not None and file_size > limit)
                sliced = bytes(buf[:limit])
                total = file_size if file_size is not None else len(sliced)
                return sliced, total, truncated
            except CapabilityNotSupportedError:
                pass

        transport = getattr(conn, "transport", None)
        can_full_preload = (
            transport is not None
            and supports_capability(transport, FileCapableTransport)
            and file_size is not None
            and file_size <= max_preload_bytes
        )
        # Совместимость со случаями, когда read_file() явно подменён моком в unit-тестах
        is_mocked_read = _has_overridden_read_file(conn)
        if (can_full_preload or (is_mocked_read and (file_size is None or file_size <= max_preload_bytes))):
            raw_content = await conn.files.read_file(path, encoding=None)
            encoded = (
                raw_content
                if isinstance(raw_content, bytes)
                else str(raw_content).encode("utf-8")
            )
            truncated = len(encoded) > limit or (file_size is not None and file_size > limit)
            sliced = encoded[:limit] if len(encoded) > limit else encoded
            return sliced, (file_size if file_size is not None else len(encoded)), truncated

        if (
            allow_shell_fallback
            and entry.transport != "winrm"
            and (transport is None or supports_capability(transport, CommandTransport))
        ):
            head_res = await conn.run(
                f"head -c {limit + 1} -- {shlex.quote(path)}",
                raise_on_error=False,
            )
            if head_res.ok:
                encoded = head_res.stdout.encode("utf-8", errors="replace")
                truncated = len(encoded) > limit or (file_size is not None and file_size > limit)
                sliced = encoded[:limit]
                total = file_size if file_size is not None else len(sliced)
                return sliced, total, truncated

        raise PermissionError(
            f"File {path!r} ({file_size if file_size is not None else 'unknown'} bytes) "
            f"exceeds safe read limit ({max_preload_bytes} bytes)"
        )

    async def _tool_read_file(self, arguments: dict[str, Any]) -> dict[str, Any]:
        target = arguments.get("target")
        path = arguments.get("path")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Parameter 'target' is required")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("Parameter 'path' is required")

        reg = self._active_registry()
        entry = reg.get_entry(target)
        is_prod = entry.is_production(self.policy.hitl.prod_groups)
        assessment = ActionRiskClassifier.classify_file_read(
            path,
            is_production=is_prod,
            policy=self.policy.hitl,
        )
        self._assert_not_forbidden(assessment, f"Reading {path!r} on host {entry.name!r}")

        raw_agent_id = arguments.get("agent_id")
        raw_role = arguments.get("role")
        _, policy_eval = await self._evaluate_policy_gate(
            entry=entry,
            tool_name="uniconn_read_file",
            action_type="file_read",
            risk_tier=assessment.risk_tier,
            risk_reasons=assessment.reasons,
            path=path,
            agent_id=str(raw_agent_id) if raw_agent_id else None,
            role=str(raw_role) if raw_role else None,
            enforce_deny=True,
        )

        approval_id = arguments.get("approval_id")
        wait_for_appr = bool(arguments.get("wait_for_approval", self.policy.hitl.wait_for_approval))
        policy_requires_appr = policy_eval.decision == PolicyDecision.REQUIRE_APPROVAL
        needs_approval = policy_requires_appr or (
            self.policy.hitl.enabled and assessment.requires_approval
        )
        if needs_approval:
            merged_reasons = self._merge_reasons(assessment.reasons, policy_eval.reasons)
            _, pending_payload = await self._resolve_hitl_gate(
                entry=entry,
                tool_name="uniconn_read_file",
                risk_tier=assessment.risk_tier,
                risk_reasons=tuple(merged_reasons),
                requires_approval=True,
                approval_id=str(approval_id) if approval_id is not None else None,
                wait_for_approval=wait_for_appr,
                parameters={"path": path},
                agent_id=str(raw_agent_id) if raw_agent_id else None,
            )
            if pending_payload is not None:
                return pending_payload

        raw_max = arguments.get("max_bytes")
        req_max = self.policy.max_read_bytes if raw_max is None else int(raw_max)
        limit = max(1, min(req_max, self.policy.max_read_bytes))

        async with reg.create_connection(entry) as conn:
            file_size = await self._inspect_regular_file_stat(
                conn,
                path,
                forbid_msg=f"Reading non-regular file or device {path!r} is forbidden",
            )

            max_preload_bytes = max(limit * 4, self.policy.max_read_bytes)
            sliced, total_bytes, truncated = await self._read_bounded_prefix(
                conn,
                entry,
                path,
                limit,
                file_size=file_size,
                max_preload_bytes=max_preload_bytes,
                allow_shell_fallback=True,
            )
            text = sliced.decode("utf-8", errors="replace")

            return {
                "target": entry.name,
                "path": path,
                "content": SecretMaskingFilter._mask_string(text),
                "total_bytes": total_bytes,
                "truncated": truncated,
            }

    async def _tool_stat_path(self, arguments: dict[str, Any]) -> dict[str, Any]:
        target = arguments.get("target")
        path = arguments.get("path")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Parameter 'target' is required")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("Parameter 'path' is required")

        reg = self._active_registry()
        entry = reg.get_entry(target)
        is_prod = entry.is_production(self.policy.hitl.prod_groups)
        assessment = ActionRiskClassifier.classify_file_read(
            path,
            is_production=is_prod,
            policy=self.policy.hitl,
        )
        self._assert_not_forbidden(assessment, f"Inspecting {path!r} on host {entry.name!r}")

        raw_agent_id = arguments.get("agent_id")
        _, policy_eval = await self._evaluate_policy_gate(
            entry=entry,
            tool_name="uniconn_stat_path",
            action_type="file_read",
            risk_tier=assessment.risk_tier,
            risk_reasons=assessment.reasons,
            path=path,
            agent_id=str(raw_agent_id) if raw_agent_id else None,
            enforce_deny=True,
        )
        if policy_eval.decision == PolicyDecision.REQUIRE_APPROVAL:
            approval_id = arguments.get("approval_id")
            wait_for_appr = bool(arguments.get("wait_for_approval", self.policy.hitl.wait_for_approval))
            merged_reasons = self._merge_reasons(assessment.reasons, policy_eval.reasons)
            _, pending_payload = await self._resolve_hitl_gate(
                entry=entry,
                tool_name="uniconn_stat_path",
                risk_tier=assessment.risk_tier,
                risk_reasons=tuple(merged_reasons),
                requires_approval=True,
                approval_id=str(approval_id) if approval_id is not None else None,
                wait_for_approval=wait_for_appr,
                parameters={"path": path},
                agent_id=str(raw_agent_id) if raw_agent_id else None,
            )
            if pending_payload is not None:
                return pending_payload

        async with reg.create_connection(entry) as conn:
            exists = await conn.files.exists(path)
            if not exists:
                return {"target": entry.name, "path": path, "exists": False, "stat": None}
            st = await conn.files.stat(path)
            return {
                "target": entry.name,
                "path": path,
                "exists": True,
                "stat": _sanitize_json_value(dict(st)),
            }

    async def _tool_checksum(self, arguments: dict[str, Any]) -> dict[str, Any]:
        raw_targets = arguments.get("targets")
        path = arguments.get("path")
        if not raw_targets:
            raise ValueError("Parameter 'targets' is required")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("Parameter 'path' is required")
        raw_algo = str(arguments.get("algorithm") or "sha256").lower()
        algo: Literal["sha256", "sha1", "md5"]
        if raw_algo == "md5":
            algo = "md5"
        elif raw_algo == "sha1":
            algo = "sha1"
        elif raw_algo == "sha256":
            algo = "sha256"
        else:
            raise ValueError(f"Unsupported checksum algorithm: {raw_algo!r}")

        reg = self._active_registry()
        entries = reg.resolve_targets(raw_targets)
        is_prod = any(e.is_production(self.policy.hitl.prod_groups) for e in entries)
        assessment = ActionRiskClassifier.classify_file_read(
            path,
            is_production=is_prod,
            policy=self.policy.hitl,
        )
        self._assert_not_forbidden(assessment, f"Hashing {path!r}")

        raw_agent_id = arguments.get("agent_id")
        raw_role = arguments.get("role")
        pending_payload = await self._enforce_read_inspection_policy(
            entries,
            tool_name="uniconn_checksum",
            action_type="file_read",
            risk_tier=assessment.risk_tier,
            risk_reasons=assessment.reasons,
            path=path,
            arguments={
                **arguments,
                "agent_id": str(raw_agent_id) if raw_agent_id else None,
                "role": str(raw_role) if raw_role else None,
            },
            parameters={"path": path, "algorithm": algo},
        )
        if pending_payload is not None:
            return pending_payload

        sem = asyncio.Semaphore(self.policy.max_concurrent_hosts)

        async def _hash_one(entry: MCPHostEntry) -> tuple[str, str | None]:
            async with sem, reg.create_connection(entry) as conn:
                if getattr(conn, "dry_run", False):
                    return entry.name, None
                await self._inspect_regular_file_stat(
                    conn,
                    path,
                    forbid_msg=f"Hashing non-regular file, symlink, or device {path!r} is forbidden",
                )
                return entry.name, await conn.files.checksum(path, algorithm=algo)

        pairs = await asyncio.gather(*(_hash_one(e) for e in entries))
        checksums: dict[str, str | None] = dict(pairs)

        unique_hashes = {h for h in checksums.values() if h is not None}
        return {
            "path": path,
            "algorithm": algo,
            "checksums": checksums,
            "all_match": len(unique_hashes) == 1 and None not in checksums.values(),
        }

    @staticmethod
    async def _inspect_regular_file_stat(
        conn: Any,
        path: str,
        *,
        forbid_msg: str,
    ) -> int | None:
        """Fail-closed проверка через ``lstat``/``stat``: только обычный файл (не symlink/FIFO/device)."""
        st: Any = None
        try:
            lstat_fn: Any = (
                getattr(conn.files, "lstat", None) if hasattr(type(conn.files), "lstat") else None
            )
            if callable(lstat_fn):
                st = await cast(Any, lstat_fn)(path)
            else:
                st = await conn.files.stat(path)
        except (IsADirectoryError, PermissionError, FileNotFoundError):
            raise
        except (
            OSError,
            ExecutionError,
            FileTransferError,
            CapabilityNotSupportedError,
            TimeoutError,
            ConnectionError,
            RuntimeError,
            ValueError,
        ) as exc:
            raise PermissionError(f"{forbid_msg} (stat check failed: {exc})") from exc

        if not isinstance(st, Mapping):
            raise PermissionError(f"{forbid_msg} (stat returned invalid metadata)")
        if st.get("is_dir"):
            raise IsADirectoryError(f"Path {path!r} is a directory, not a regular file")
        if st.get("is_symlink") is not False or st.get("is_file") is not True:
            raise PermissionError(forbid_msg)
        raw_sz = st.get("size")
        if raw_sz is None:
            return None
        if isinstance(raw_sz, int) and not isinstance(raw_sz, bool) and raw_sz >= 0:
            return raw_sz
        raise PermissionError(f"{forbid_msg} (stat missing valid file size)")

    async def _inspect_remote_file_for_diff(
        self,
        entry: MCPHostEntry,
        path: str,
        new_content: str,
    ) -> tuple[bool, str]:
        """Проверить метаданные файла через ``stat()`` и безопасно вычислить unified diff."""
        old_text: str | None = None
        exists = False
        preview_limit = self.policy.max_diff_preview_bytes
        try:
            async with self._active_registry().create_connection(entry) as conn:
                exists = await conn.files.exists(path)
                if not exists:
                    return False, build_unified_diff(path, None, new_content)

                file_size = await self._inspect_regular_file_stat(
                    conn,
                    path,
                    forbid_msg=f"Inspecting non-regular file or device {path!r} is forbidden",
                )

                if file_size is not None and file_size > preview_limit:
                    omitted_diff = (
                        f"--- {path}\n"
                        f"+++ {path}\n"
                        f"@@ diff preview omitted: file size ({file_size} bytes) exceeds "
                        f"max_diff_preview_bytes ({preview_limit}) @@\n"
                    )
                    return True, omitted_diff

                is_mocked_read = _has_overridden_read_file(conn)
                if _supports_native_streaming_read(conn) or file_size is not None or is_mocked_read:
                    raw_bytes, _, truncated = await self._read_bounded_prefix(
                        conn,
                        entry,
                        path,
                        preview_limit,
                        file_size=file_size,
                        max_preload_bytes=preview_limit,
                        allow_shell_fallback=False,
                    )
                    if truncated and (file_size is None or file_size > preview_limit):
                        return True, (
                            f"--- {path}\n"
                            f"+++ {path}\n"
                            f"@@ diff preview omitted: file size exceeds "
                            f"max_diff_preview_bytes ({preview_limit}) @@\n"
                        )
                    old_text = raw_bytes.decode("utf-8", errors="replace")
                else:
                    return True, (
                        f"--- {path}\n"
                        f"+++ {path}\n"
                        "@@ diff preview omitted: remote file size could not be verified safely @@\n"
                    )
        except (IsADirectoryError, PermissionError):
            raise
        except (
            OSError,
            ExecutionError,
            FileTransferError,
            CapabilityNotSupportedError,
            TimeoutError,
            ConnectionError,
            RuntimeError,
            ValueError,
        ) as exc:
            _logger.debug(
                "Remote diff inspection fallback to empty baseline for %s:%s (%s)",
                entry.name,
                path,
                exc,
            )
        return exists, build_unified_diff(path, old_text, new_content)

    async def _prepare_write_gates(
        self,
        *,
        entry: MCPHostEntry,
        path: str,
        content: str,
        is_prod: bool,
        agent_id: str | None,
        role: str | None,
        forbidden_context: str,
        always_inspect_diff: bool = False,
    ) -> tuple[Any, Any, str | None]:
        """Выполнить валидацию пути и политик строго до чтения удалённого файла для diff."""
        assessment = ActionRiskClassifier.classify_file_write(
            path,
            file_exists=False,
            is_production=is_prod,
            policy=self.policy.hitl,
        )
        self._assert_not_forbidden(assessment, forbidden_context)
        _, policy_eval = await self._evaluate_policy_gate(
            entry=entry,
            tool_name="uniconn_write_file",
            action_type="file_write",
            risk_tier=assessment.risk_tier,
            risk_reasons=assessment.reasons,
            path=path,
            agent_id=agent_id,
            role=role,
            enforce_deny=True,
        )

        diff_str: str | None = None
        should_inspect = (
            always_inspect_diff
            or self.policy.hitl.enabled
            or policy_eval.decision == PolicyDecision.REQUIRE_APPROVAL
        )
        if should_inspect:
            file_exists, diff_str = await self._inspect_remote_file_for_diff(entry, path, content)
            if file_exists:
                updated_assessment = ActionRiskClassifier.classify_file_write(
                    path,
                    file_exists=True,
                    is_production=is_prod,
                    policy=self.policy.hitl,
                )
                prev_tier = assessment.risk_tier
                assessment = updated_assessment
                if updated_assessment.risk_tier != prev_tier:
                    _, policy_eval = await self._evaluate_policy_gate(
                        entry=entry,
                        tool_name="uniconn_write_file",
                        action_type="file_write",
                        risk_tier=assessment.risk_tier,
                        risk_reasons=assessment.reasons,
                        path=path,
                        agent_id=agent_id,
                        role=role,
                        enforce_deny=True,
                    )

        return assessment, policy_eval, diff_str

    async def _tool_write_file(self, arguments: dict[str, Any]) -> dict[str, Any]:
        hitl_override_ok = self.policy.hitl.enabled and self.policy.hitl.allow_operator_override
        if not self.policy.allow_write and not hitl_override_ok:
            raise PermissionError(
                "File modification (uniconn_write_file) is disabled by default MCP security "
                "policy (start server with --allow-write to enable)."
            )

        target = arguments.get("target")
        path = arguments.get("path")
        content = arguments.get("content")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("Parameter 'target' is required")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("Parameter 'path' is required")
        if not isinstance(content, str):
            raise ValueError("Parameter 'content' must be a string")

        atomic = bool(arguments.get("atomic", True))
        reg = self._active_registry()
        entry = reg.get_entry(target)
        is_prod = entry.is_production(self.policy.hitl.prod_groups)
        raw_agent_id = arguments.get("agent_id")
        raw_role = arguments.get("role")
        agent_id_str = str(raw_agent_id) if raw_agent_id else None
        role_str = str(raw_role) if raw_role else None
        approval_id = arguments.get("approval_id")
        has_approval_id = approval_id is not None and bool(str(approval_id).strip())

        assessment, policy_eval, diff_str = await self._prepare_write_gates(
            entry=entry,
            path=path,
            content=content,
            is_prod=is_prod,
            agent_id=agent_id_str,
            role=role_str,
            forbidden_context=f"Writing to {path!r} on host {entry.name!r}",
            always_inspect_diff=has_approval_id,
        )

        wait_for_appr = bool(arguments.get("wait_for_approval", self.policy.hitl.wait_for_approval))
        policy_requires_appr = policy_eval.decision == PolicyDecision.REQUIRE_APPROVAL
        needs_approval = policy_requires_appr or (
            self.policy.hitl.enabled
            and (assessment.requires_approval or not self.policy.allow_write)
        )
        merged_reasons = self._merge_reasons(assessment.reasons, policy_eval.reasons)
        hmac_params = {"path": path, "content": content, "atomic": atomic}

        consumed_req, pending_payload = await self._resolve_hitl_gate(
            entry=entry,
            tool_name="uniconn_write_file",
            risk_tier=assessment.risk_tier,
            risk_reasons=tuple(merged_reasons),
            requires_approval=needs_approval,
            approval_id=str(approval_id) if approval_id is not None else None,
            wait_for_approval=wait_for_appr,
            parameters=hmac_params,
            diff=diff_str,
            agent_id=agent_id_str,
        )
        if pending_payload is not None:
            return pending_payload

        async with reg.create_connection(entry) as conn:
            await conn.files.write_file(path, content, atomic=atomic)
            result_payload: dict[str, Any] = {
                "target": entry.name,
                "path": path,
                "bytes_written": len(content.encode("utf-8")),
                "atomic": atomic,
                "risk_tier": assessment.risk_tier.value,
                "policy_decision": policy_eval.decision.value,
                "dry_run": self.policy.dry_run,
            }
            if consumed_req is not None:
                result_payload["approval"] = self._serialize_approval(consumed_req)
            return result_payload


__all__ = ["MCPFileToolsMixin"]
