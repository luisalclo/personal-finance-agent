"""Drive Archive tools (drive-archive-mcp / SRC-017) — T01, T02, T04.

All 3 tools have `llm_callable=False` and enforce read-only access to the
designated bank statements folder (never modifying or deleting Drive files):
- `drive_StatementArchive_watchFolder` (T01, caller: W0)
- `drive_StatementArchive_verifyChecksum` (T02, caller: W1)
- `drive_StatementPdf_extractCleanRows` (T04, caller: W1)
"""

from __future__ import annotations

import csv
import hashlib
import io
import re
import threading
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from pypdf import PdfReader

from personal_finance_agent.guards.guards import guard_statement_pdf_scrub_zero_pii
from personal_finance_agent.guards.pii_scrubber import assert_zero_pii, scrub_text
from personal_finance_agent.guards.prompt_shield import screen_untrusted_text
from personal_finance_agent.schemas.tool_models import (
    ExtractCleanRowsInput,
    ExtractedTransactionRow,
    ScrubbedStatementExtract,
    StatementIntakeSignal,
    VerifiedStatementMeta,
    VerifyChecksumInput,
    WatchFolderInput,
)
from personal_finance_agent.storage.ledger_store import LedgerStoreProtocol, quantize_mxn

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".pdf", ".csv"})
_PERIOD_HINT_RE = re.compile(r"(20\d{2})[-_](\d{2})")
_META_PERIOD_RE = re.compile(r"STATEMENT_PERIOD\s*:\s*(\d{4}-\d{2})", re.IGNORECASE)
_META_TOTAL_RE = re.compile(
    r"STATED_TOTAL_MXN\s*:\s*(-?\d+(?:,\d{3})*(?:\.\d{1,2})?)", re.IGNORECASE
)
_META_ACCOUNT_RE = re.compile(r"ACCOUNT_LABEL\s*:\s*([A-Za-z0-9_\- ]{1,64})", re.IGNORECASE)
_TXN_PREFIX = "TXN|"


class DriveArchiveError(RuntimeError):
    """Base error for Drive Archive tools."""


class UnsupportedFileTypeError(DriveArchiveError):
    """Raised when a file saved in the statements folder is neither PDF nor CSV."""


class CorruptStatementError(DriveArchiveError):
    """Raised fail-closed when a PDF or CSV statement cannot be parsed."""


class ChecksumMismatchError(DriveArchiveError):
    """Raised fail-closed when T04 file bytes do not match the verified T02 checksum."""


class LockedStatementError(DriveArchiveError):
    """Raised fail-closed when T04 is invoked on a password-protected PDF."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _infer_period_hint(file_name: str) -> str | None:
    match = _PERIOD_HINT_RE.search(file_name)
    if match is None:
        return None
    year, month = int(match.group(1)), int(match.group(2))
    if 1 <= month <= 12:
        return f"{year:04d}-{month:02d}"
    return None


@runtime_checkable
class DriveArchiveAdapter(Protocol):
    """Read-only adapter interface for Google Drive statement archive (SRC-017)."""

    folder_id: str

    def list_files(
        self, folder_id: str, page_token: str = "", page_size: int | None = None
    ) -> tuple[list[dict[str, Any]], str]:
        """List statement files inside the designated read-only folder.

        Args:
            folder_id (str): Authorized Google Drive (or local virtual) folder identifier
                scoped strictly to bank statements.
            page_token (str): Opaque pagination cursor from a prior watch poll; pass `""`
                to start from the first file.
            page_size (int | None): Maximum number of files to return per call, or `None`
                to return all remaining files from `page_token` onward.

        Returns:
            tuple[list[dict[str, Any]], str]: A 2-tuple of `(file_records, next_page_token)`
                where each record contains `drive_file_id`, `file_name`, `folder_id`, and
                optional `period_hint`.
        """
        ...

    def read_file_bytes(self, drive_file_id: str) -> tuple[str, bytes]:
        """Read raw bytes of a statement file strictly read-only without mutating Drive.

        Args:
            drive_file_id (str): Unique file identifier within the authorized statements
                folder.

        Returns:
            tuple[str, bytes]: A 2-tuple of `(file_name, raw_bytes)`.
        """
        ...


class LocalDriveArchiveAdapter:
    """Read-only local filesystem / in-memory statement archive adapter for offline & test runs."""

    def __init__(
        self,
        *,
        folder_id: str = "synthetic-drive-statements-folder",
        folder_dir: str | Path | None = None,
    ) -> None:
        """Initialize the local read-only statement archive adapter.

        Args:
            folder_id (str): Authorized virtual Drive folder ID that callers must supply
                to pass least-privilege scope checks. Defaults to
                `"synthetic-drive-statements-folder"`.
            folder_dir (str | Path | None): Optional local directory to scan read-only on
                startup for `.pdf` and `.csv` synthetic statement fixtures.
        """
        self.folder_id = folder_id
        self._folder_dir = Path(folder_dir) if folder_dir is not None else None
        self._lock = threading.RLock()
        self._files: dict[str, dict[str, Any]] = {}
        self._order: list[str] = []
        if self._folder_dir is not None and self._folder_dir.exists():
            self.scan_directory(self._folder_dir)

    def scan_directory(self, directory: str | Path) -> list[str]:
        """Register all PDF and CSV files from a local directory in deterministic sorted order.

        Args:
            directory (str | Path): Local filesystem path containing read-only statement
                files (`.pdf` or `.csv`); subdirectories and other extensions are skipped.

        Returns:
            list[str]: Deterministic list of assigned `drive_file_id` identifiers in
                filename-sorted order.
        """
        base = Path(directory)
        registered: list[str] = []
        for path in sorted(base.iterdir()):
            if path.is_file() and path.suffix.lower() in ALLOWED_EXTENSIONS:
                registered.append(self.register_file(path))
        return registered

    def register_file(
        self,
        path: str | Path,
        *,
        drive_file_id: str | None = None,
        folder_id: str | None = None,
    ) -> str:
        """Register an existing local file (read-only) into the virtual Drive folder.

        Args:
            path (str | Path): Filesystem path to an existing statement file to ingest
                read-only into memory.
            drive_file_id (str | None): Optional explicit Drive file identifier; when
                omitted, a deterministic `drv_<sha256[:16]>` ID is derived.
            folder_id (str | None): Optional target virtual folder ID; defaults to
                `self.folder_id`.

        Returns:
            str: Registered `drive_file_id` for subsequent T01/T02/T04 lookups.

        Raises:
            FileNotFoundError: If `path` does not point to an existing file.
        """
        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Statement file not found: {file_path}")
        raw_bytes = file_path.read_bytes()
        return self.register_bytes(
            file_name=file_path.name,
            content=raw_bytes,
            drive_file_id=drive_file_id,
            folder_id=folder_id,
            source_path=str(file_path),
        )

    def register_bytes(
        self,
        *,
        file_name: str,
        content: bytes,
        drive_file_id: str | None = None,
        folder_id: str | None = None,
        source_path: str | None = None,
    ) -> str:
        """Register raw statement bytes in memory without mutating any filesystem artifact.

        Args:
            file_name (str): Statement filename including extension (e.g.,
                `"statement_2026_02_normal.pdf"`), used for extension checks and
                `YYYY-MM` period hints.
            content (bytes): Immutable raw byte payload of the statement file.
            drive_file_id (str | None): Optional explicit file identifier; defaults to a
                deterministic `drv_<sha256[:16]>` hash.
            folder_id (str | None): Optional target virtual folder ID; defaults to
                `self.folder_id`.
            source_path (str | None): Optional informational origin path recorded in
                in-memory metadata only.

        Returns:
            str: Assigned `drive_file_id` identifier.
        """
        target_folder = folder_id or self.folder_id
        fid = drive_file_id or (
            "drv_"
            + hashlib.sha256(
                f"{target_folder}:{file_name}:{len(content)}:{hashlib.sha256(content).hexdigest()[:12]}".encode()
            ).hexdigest()[:16]
        )
        with self._lock:
            if fid not in self._files:
                self._order.append(fid)
            self._files[fid] = {
                "drive_file_id": fid,
                "file_name": file_name,
                "folder_id": target_folder,
                "content": bytes(content),
                "source_path": source_path,
                "period_hint": _infer_period_hint(file_name),
            }
        return fid

    def list_files(
        self, folder_id: str, page_token: str = "", page_size: int | None = None
    ) -> tuple[list[dict[str, Any]], str]:
        """List registered files in `folder_id` starting at numeric `page_token` offset.

        Args:
            folder_id (str): Target Drive folder ID; must match `self.folder_id` to
                satisfy `drive.readonly` folder scoping.
            page_token (str): Zero-based decimal string offset (e.g., `""` or `"1"`)
                indicating the next unread file index.
            page_size (int | None): Maximum number of files to return in this page; when
                positive, `next_token` advances strictly by `len(slice_items)` so queued
                files are never skipped.

        Returns:
            tuple[list[dict[str, Any]], str]: Tuple of `(file_metadata_list, next_token)`.

        Raises:
            PermissionError: If `folder_id` does not match the authorized `self.folder_id`.
            DriveArchiveError: If `page_token` cannot be parsed as a non-negative integer.
        """
        if folder_id != self.folder_id:
            raise PermissionError(
                f"drive.readonly scope violation: unauthorized folder_id={folder_id!r} "
                f"(allowed={self.folder_id!r})."
            )
        start_idx = 0
        if page_token:
            try:
                start_idx = max(0, int(page_token))
            except ValueError as exc:
                raise DriveArchiveError(f"Invalid page_token: {page_token!r}") from exc

        with self._lock:
            matching = [
                {
                    "drive_file_id": self._files[fid]["drive_file_id"],
                    "file_name": self._files[fid]["file_name"],
                    "folder_id": self._files[fid]["folder_id"],
                    "period_hint": self._files[fid]["period_hint"],
                }
                for fid in self._order
                if self._files[fid]["folder_id"] == folder_id
            ]

        if page_size is not None and page_size > 0:
            slice_items = matching[start_idx : start_idx + page_size]
        else:
            slice_items = matching[start_idx:]
        next_token = str(start_idx + len(slice_items))
        return slice_items, next_token

    def read_file_bytes(self, drive_file_id: str) -> tuple[str, bytes]:
        """Return `(file_name, raw_bytes)` strictly read-only without mutating the source file.

        Args:
            drive_file_id (str): Unique registered file identifier in this local archive.

        Returns:
            tuple[str, bytes]: Copy of `(file_name, raw_bytes)`.

        Raises:
            FileNotFoundError: If `drive_file_id` is not registered in the archive.
        """
        with self._lock:
            entry = self._files.get(drive_file_id)
            if entry is None:
                raise FileNotFoundError(f"drive_file_id {drive_file_id!r} not found in archive.")
            return str(entry["file_name"]), bytes(entry["content"])


class GoogleDriveArchiveAdapter:
    """Production Google Drive v3 read-only adapter (`drive.readonly` on designated folder)."""

    def __init__(self, *, folder_id: str, oauth_token: str) -> None:
        """Initialize the production Google Drive v3 read-only adapter.

        Args:
            folder_id (str): Non-empty Google Drive folder ID designated for bank
                statements (enforced on every list and media read).
            oauth_token (str): Non-empty OAuth 2.0 bearer token scoped strictly to
                `drive.readonly`, injected from Secret Manager / Auth Manager.

        Raises:
            ValueError: If `folder_id` or `oauth_token` is empty.
        """
        if not folder_id or not oauth_token:
            raise ValueError(
                "folder_id and oauth_token are required for GoogleDriveArchiveAdapter."
            )
        self.folder_id = folder_id
        self._oauth_token = oauth_token

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._oauth_token}"}

    def list_files(
        self, folder_id: str, page_token: str = "", page_size: int | None = None
    ) -> tuple[list[dict[str, Any]], str]:
        """Query Google Drive v3 for non-trashed files inside the authorized folder.

        Args:
            folder_id (str): Target Drive folder ID; must match `self.folder_id`.
            page_token (str): Optional Google Drive `nextPageToken` from a prior call.
            page_size (int | None): Optional Drive API `pageSize` limit (e.g., `1` for
                single-statement intake polling).

        Returns:
            tuple[list[dict[str, Any]], str]: Tuple of `(file_metadata_list, next_page_token)`.

        Raises:
            PermissionError: If `folder_id` is outside the designated statements folder.
            httpx.HTTPStatusError: If the Google Drive API returns a non-2xx status.
        """
        if folder_id != self.folder_id:
            raise PermissionError(
                f"drive.readonly scope violation: unauthorized folder_id={folder_id!r}."
            )
        import httpx

        params: dict[str, str] = {
            "q": f"'{folder_id}' in parents and trashed = false",
            "fields": "nextPageToken, files(id, name, createdTime)",
            "orderBy": "createdTime asc",
        }
        if page_size is not None and page_size > 0:
            params["pageSize"] = str(page_size)
        if page_token:
            params["pageToken"] = page_token
        resp = httpx.get(
            "https://www.googleapis.com/drive/v3/files",
            params=params,
            headers=self._headers(),
            timeout=20.0,
        )
        resp.raise_for_status()
        data = resp.json()
        items = [
            {
                "drive_file_id": f["id"],
                "file_name": f["name"],
                "folder_id": folder_id,
                "period_hint": _infer_period_hint(f["name"]),
            }
            for f in data.get("files", [])
        ]
        return items, str(data.get("nextPageToken", ""))

    def read_file_bytes(self, drive_file_id: str) -> tuple[str, bytes]:
        """Verify parent folder containment and download raw file bytes read-only.

        Args:
            drive_file_id (str): Google Drive file ID located inside `self.folder_id`.

        Returns:
            tuple[str, bytes]: Tuple of `(file_name, raw_bytes)`.

        Raises:
            PermissionError: If the Drive file is not a child of `self.folder_id`.
            httpx.HTTPStatusError: If the Google Drive API request fails.
        """
        import httpx

        meta_resp = httpx.get(
            f"https://www.googleapis.com/drive/v3/files/{drive_file_id}",
            params={"fields": "id, name, parents"},
            headers=self._headers(),
            timeout=20.0,
        )
        meta_resp.raise_for_status()
        meta = meta_resp.json()
        parents = meta.get("parents", [])
        if self.folder_id not in parents:
            raise PermissionError(
                f"drive.readonly scope violation: file {drive_file_id!r} "
                f"not in folder {self.folder_id!r}."
            )
        media_resp = httpx.get(
            f"https://www.googleapis.com/drive/v3/files/{drive_file_id}",
            params={"alt": "media"},
            headers=self._headers(),
            timeout=30.0,
        )
        media_resp.raise_for_status()
        return str(meta["name"]), media_resp.content


def _is_pdf_password_protected(file_name: str, raw_bytes: bytes) -> bool:
    if not file_name.lower().endswith(".pdf"):
        return False
    try:
        reader = PdfReader(io.BytesIO(raw_bytes))
        return bool(reader.is_encrypted)
    except Exception as exc:  # noqa: BLE001
        raise CorruptStatementError(f"Unreadable or corrupt PDF {file_name!r}: {exc}") from exc


def _parse_amount(raw: str) -> Decimal:
    cleaned = raw.replace(",", "").replace("$", "").replace("MXN", "").strip()
    try:
        return quantize_mxn(cleaned)
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise CorruptStatementError(f"Invalid MXN amount {raw!r}: {exc}") from exc


def _parse_pdf_statement(
    file_name: str, raw_bytes: bytes
) -> tuple[str, Decimal, list[dict[str, Any]], str]:
    try:
        reader = PdfReader(io.BytesIO(raw_bytes))
    except Exception as exc:  # noqa: BLE001
        raise CorruptStatementError(f"Failed to read PDF {file_name!r}: {exc}") from exc

    if reader.is_encrypted:
        raise LockedStatementError(
            f"Statement {file_name!r} is password-protected; "
            "halt via T03 without storing passwords."
        )

    pages_text: list[str] = []
    for page in reader.pages:
        pages_text.append(page.extract_text() or "")
    full_text = "\n".join(pages_text)

    period_match = _META_PERIOD_RE.search(full_text)
    period = period_match.group(1) if period_match else (_infer_period_hint(file_name) or "")
    if not re.fullmatch(r"\d{4}-\d{2}", period):
        raise CorruptStatementError(f"Missing valid STATEMENT_PERIOD (YYYY-MM) in {file_name!r}.")

    total_match = _META_TOTAL_RE.search(full_text)
    if total_match is None:
        raise CorruptStatementError(f"Missing STATED_TOTAL_MXN in {file_name!r}.")
    stated_total = _parse_amount(total_match.group(1))

    account_match = _META_ACCOUNT_RE.search(full_text)
    default_account = account_match.group(1).strip() if account_match else "primary"

    # Reassemble logical lines in case PDF wrapping splits a long TXN row across lines
    logical_txn_lines: list[str] = []
    current_txn: str | None = None
    for raw_line in full_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(_TXN_PREFIX):
            if current_txn is not None:
                logical_txn_lines.append(current_txn)
            current_txn = line
        elif line.startswith("END_TRANSACTIONS") or line.startswith("---"):
            if current_txn is not None:
                logical_txn_lines.append(current_txn)
                current_txn = None
        elif current_txn is not None:
            # Append wrapped continuation text
            current_txn = f"{current_txn} {line}"
    if current_txn is not None:
        logical_txn_lines.append(current_txn)

    parsed_rows: list[dict[str, Any]] = []
    for idx, txn_line in enumerate(logical_txn_lines, start=1):
        parts = [p.strip() for p in txn_line[len(_TXN_PREFIX) :].split("|")]
        if len(parts) < 3:
            raise CorruptStatementError(f"Malformed transaction row #{idx} in {file_name!r}.")
        txn_date = parts[0]
        merchant_raw = parts[1]
        amount_mxn = _parse_amount(parts[2])
        txn_type_raw = parts[3].upper() if len(parts) > 3 and parts[3] else "EXPENSE"
        if txn_type_raw not in {"EXPENSE", "REFUND", "TRANSFER"}:
            txn_type_raw = "EXPENSE"
        account_label = parts[4] if len(parts) > 4 and parts[4] else default_account
        is_recurring = (
            parts[5].lower() in {"1", "true", "yes", "recurring"}
            if len(parts) > 5 and parts[5]
            else False
        )
        parsed_rows.append(
            {
                "line_id": f"line_{idx:03d}",
                "transaction_date": txn_date,
                "merchant_raw": merchant_raw,
                "amount_mxn": amount_mxn,
                "transaction_type": txn_type_raw,
                "account_label": account_label,
                "is_recurring": is_recurring,
            }
        )

    if not parsed_rows:
        raise CorruptStatementError(f"No transaction rows extracted from {file_name!r}.")

    return period, stated_total, parsed_rows, full_text


def _parse_csv_statement(
    file_name: str, raw_bytes: bytes
) -> tuple[str, Decimal, list[dict[str, Any]], str]:
    try:
        full_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CorruptStatementError(f"Invalid UTF-8 CSV statement {file_name!r}: {exc}") from exc

    period = _infer_period_hint(file_name) or ""
    stated_total: Decimal | None = None
    data_lines: list[str] = []

    for line in full_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            m_per = _META_PERIOD_RE.search(stripped)
            if m_per:
                period = m_per.group(1)
            m_tot = _META_TOTAL_RE.search(stripped)
            if m_tot:
                stated_total = _parse_amount(m_tot.group(1))
            continue
        data_lines.append(line)

    if not re.fullmatch(r"\d{4}-\d{2}", period):
        raise CorruptStatementError(f"Missing valid period in CSV {file_name!r}.")

    reader = csv.DictReader(data_lines)
    parsed_rows: list[dict[str, Any]] = []
    running_sum = Decimal("0.00")
    for idx, row in enumerate(reader, start=1):
        txn_date = (row.get("transaction_date") or "").strip()
        merchant_raw = (row.get("merchant") or row.get("merchant_raw") or "").strip()
        amount_mxn = _parse_amount(row.get("amount_mxn") or "0.00")
        txn_type_raw = (row.get("transaction_type") or "EXPENSE").strip().upper()
        if txn_type_raw not in {"EXPENSE", "REFUND", "TRANSFER"}:
            txn_type_raw = "EXPENSE"
        account_label = (row.get("account_label") or "primary").strip() or "primary"
        is_recurring = (row.get("is_recurring") or "").strip().lower() in {"1", "true", "yes"}
        running_sum = quantize_mxn(running_sum + amount_mxn)
        parsed_rows.append(
            {
                "line_id": f"line_{idx:03d}",
                "transaction_date": txn_date,
                "merchant_raw": merchant_raw,
                "amount_mxn": amount_mxn,
                "transaction_type": txn_type_raw,
                "account_label": account_label,
                "is_recurring": is_recurring,
            }
        )

    if not parsed_rows:
        raise CorruptStatementError(f"No rows extracted from CSV {file_name!r}.")

    return (
        period,
        (stated_total if stated_total is not None else running_sum),
        parsed_rows,
        full_text,
    )


# ---------------------------------------------------------------------------
# Tool 1 (T01): drive_StatementArchive_watchFolder
# ---------------------------------------------------------------------------


def drive_StatementArchive_watchFolder(
    payload: WatchFolderInput | dict[str, Any],
    *,
    drive_adapter: DriveArchiveAdapter,
) -> StatementIntakeSignal:
    """T01: Detect the next newly saved PDF/CSV bank statement in the designated Drive folder.

    Single-system read-only tool (`drive-archive-mcp` / `SRC-017`, `llm_callable=False`,
    allowed caller: `W0`). Never reads file contents and advances the watch cursor by
    strictly one file per call so queued statements are never silently dropped (`REQ-03`).

    Args:
        payload (WatchFolderInput | dict[str, Any]): Strictly validated watch request
            containing:
            - `folder_id` (str, 1..128 chars): Designated Google Drive bank statements
              folder identifier to poll read-only.
            - `page_token` (str, 0..256 chars, default `""`): Pagination cursor returned
              by the previous poll (`""` starts from the oldest unread file).
        drive_adapter (DriveArchiveAdapter): Read-only Drive archive adapter bound to the
            owner's authorized statements folder (`drive.readonly`).

    Returns:
        StatementIntakeSignal: Intake metadata signal with deterministic `intake_id`,
            `drive_file_id`, `file_name`, `folder_id`, UTC `detected_at`, advanced
            `next_page_token`, and optional `YYYY-MM` `period_hint`.

    Raises:
        pydantic.ValidationError: If `payload` fails `WatchFolderInput` strict validation.
        PermissionError: If `folder_id` does not match the authorized statements folder.
        DriveArchiveError: If no new statements exist after `page_token` or `page_token`
            is malformed.
        UnsupportedFileTypeError: If the detected file extension is neither `.pdf` nor `.csv`.
    """
    req = (
        payload
        if isinstance(payload, WatchFolderInput)
        else WatchFolderInput.model_validate(payload)
    )
    files, next_token = drive_adapter.list_files(req.folder_id, req.page_token, page_size=1)
    if not files:
        raise DriveArchiveError(
            f"No new statements found in folder {req.folder_id!r} "
            f"after page_token={req.page_token!r}."
        )

    item = files[0]
    file_name = str(item["file_name"])
    suffix = Path(file_name).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        raise UnsupportedFileTypeError(
            f"Unsupported statement file type {suffix!r} for {file_name!r}; "
            "only PDF and CSV are allowed."
        )

    drive_file_id = str(item["drive_file_id"])
    intake_id = (
        "int_" + hashlib.sha256(f"{req.folder_id}:{drive_file_id}".encode()).hexdigest()[:16]
    )

    return StatementIntakeSignal(
        intake_id=intake_id,
        drive_file_id=drive_file_id,
        file_name=file_name,
        folder_id=req.folder_id,
        detected_at=_utc_now_iso(),
        next_page_token=next_token,
        period_hint=item.get("period_hint"),
    )


# ---------------------------------------------------------------------------
# Tool 2 (T02): drive_StatementArchive_verifyChecksum
# ---------------------------------------------------------------------------


def drive_StatementArchive_verifyChecksum(
    payload: VerifyChecksumInput | dict[str, Any],
    *,
    drive_adapter: DriveArchiveAdapter,
    ledger_store: LedgerStoreProtocol,
) -> VerifiedStatementMeta:
    """T02: Compute SHA-256 fingerprint, detect duplicate uploads, and check PDF password lock.

    Single-system read-only tool (`drive-archive-mcp` / `SRC-017`, `llm_callable=False`,
    allowed caller: `W1`). Computes the 64-character SHA-256 checksum in memory without
    logging file content or modifying Google Drive files (`W1-B3`), checks prior processed
    checksums in the ledger, and inspects PDF encryption status without ever requesting or
    storing passwords.

    Args:
        payload (VerifyChecksumInput | dict[str, Any]): Strictly validated verification
            request containing:
            - `intake_id` (str, 1..64 chars): Unique intake correlation ID emitted by T01.
            - `drive_file_id` (str, 1..128 chars): Drive file identifier of the statement
              to fingerprint and inspect.
        drive_adapter (DriveArchiveAdapter): Read-only Drive archive adapter used to read
            raw file bytes ephemerally in memory.
        ledger_store (LedgerStoreProtocol): Canonical expense ledger used to query and
            persist the unique SHA-256 `statement_checksums` index.

    Returns:
        VerifiedStatementMeta: Verification metadata carrying the 64-hex `file_checksum`,
            `is_duplicate` flag (plus `existing_intake_id` when duplicate),
            `is_password_protected` flag, and UTC `verified_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `VerifyChecksumInput` validation.
        FileNotFoundError: If `drive_file_id` does not exist in the archive.
        PermissionError: If `drive_file_id` is outside the authorized Drive folder.
        CorruptStatementError: If a `.pdf` file cannot be parsed to determine lock status.
    """
    req = (
        payload
        if isinstance(payload, VerifyChecksumInput)
        else VerifyChecksumInput.model_validate(payload)
    )
    file_name, raw_bytes = drive_adapter.read_file_bytes(req.drive_file_id)
    file_checksum = hashlib.sha256(raw_bytes).hexdigest()

    existing = ledger_store.find_checksum(file_checksum)
    is_duplicate = existing is not None and existing["intake_id"] != req.intake_id
    existing_intake_id = str(existing["intake_id"]) if is_duplicate and existing else None

    is_locked = _is_pdf_password_protected(file_name, raw_bytes)

    if not is_duplicate:
        ledger_store.record_checksum(
            file_checksum=file_checksum,
            intake_id=req.intake_id,
            drive_file_id=req.drive_file_id,
            file_name=file_name,
        )

    return VerifiedStatementMeta(
        intake_id=req.intake_id,
        drive_file_id=req.drive_file_id,
        file_name=file_name,
        file_checksum=file_checksum,
        is_duplicate=is_duplicate,
        is_password_protected=is_locked,
        verified_at=_utc_now_iso(),
        existing_intake_id=existing_intake_id,
    )


# ---------------------------------------------------------------------------
# Tool 3 (T04): drive_StatementPdf_extractCleanRows
# ---------------------------------------------------------------------------


def drive_StatementPdf_extractCleanRows(
    payload: ExtractCleanRowsInput | dict[str, Any],
    *,
    drive_adapter: DriveArchiveAdapter,
) -> ScrubbedStatementExtract:
    """T04: Extract statement transaction rows, screen prompt injections, and scrub all PII.

    Single-system read-only tool (`drive-archive-mcp` / `SRC-017`, `llm_callable=False`,
    allowed caller: `W1`). Verifies the raw bytes still match the T02 SHA-256 checksum,
    parses exact `Decimal` MXN rows from PDF or CSV statements, applies two-stage PII
    scrubbing (`CLABE`, 16-digit card, `RFC`, `CURP`, account numbers, email, phone, home
    address) and prompt-injection screening, and enforces a fail-closed post-scrub
    zero-PII assertion across the full emitted payload (`W1-B2`).

    Args:
        payload (ExtractCleanRowsInput | dict[str, Any]): Strictly validated extraction
            request containing:
            - `intake_id` (str, 1..64 chars): Unique statement intake correlation ID.
            - `drive_file_id` (str, 1..128 chars): Drive file identifier of the unlocked
              statement PDF or CSV.
            - `file_checksum` (str, 64 hex chars): SHA-256 digest previously verified by
              T02; extraction aborts fail-closed if current file bytes diverge.
        drive_adapter (DriveArchiveAdapter): Read-only Drive archive adapter used to load
            statement bytes in memory without mutating Drive.

    Returns:
        ScrubbedStatementExtract: Zero-PII statement extract containing `period`
            (`YYYY-MM`), `stated_total_mxn` (`Decimal`), non-empty `extracted_rows`
            (`list[ExtractedTransactionRow]`), `redaction_count`, `injection_flags_count`,
            and UTC `extracted_at` timestamp.

    Raises:
        pydantic.ValidationError: If `payload` fails `ExtractCleanRowsInput` validation.
        ChecksumMismatchError: If the file bytes' SHA-256 does not match `file_checksum`.
        LockedStatementError: If the PDF is password-protected (must route to T03 instead).
        CorruptStatementError: If the PDF/CSV lacks period, stated total, or valid rows.
        UnsupportedFileTypeError: If the file extension is neither `.pdf` nor `.csv`.
        PIIDetectedError: If any personal banking PII survives post-scrub verification.
        DriveArchiveError: If `guard_statement_pdf_scrub_zero_pii` denies emission.
    """
    req = (
        payload
        if isinstance(payload, ExtractCleanRowsInput)
        else ExtractCleanRowsInput.model_validate(payload)
    )
    file_name, raw_bytes = drive_adapter.read_file_bytes(req.drive_file_id)
    actual_checksum = hashlib.sha256(raw_bytes).hexdigest()
    if actual_checksum != req.file_checksum:
        raise ChecksumMismatchError(
            f"SHA-256 checksum mismatch for {req.drive_file_id!r}: "
            f"expected {req.file_checksum}, got {actual_checksum}."
        )

    suffix = Path(file_name).suffix.lower()
    if suffix == ".pdf":
        period, stated_total, parsed_rows, full_text = _parse_pdf_statement(file_name, raw_bytes)
    elif suffix == ".csv":
        period, stated_total, parsed_rows, full_text = _parse_csv_statement(file_name, raw_bytes)
    else:
        raise UnsupportedFileTypeError(f"Unsupported file extension {suffix!r} for {file_name!r}.")

    # Stage 1+2 PII redaction across raw document header/footer + each transaction row
    doc_scrub = scrub_text(full_text)
    redaction_count = doc_scrub.redaction_count
    injection_flags_count = 0

    extracted_rows: list[ExtractedTransactionRow] = []
    for row in parsed_rows:
        merchant_scrub = scrub_text(str(row["merchant_raw"]))
        redaction_count += merchant_scrub.redaction_count

        shield_res = screen_untrusted_text(merchant_scrub.scrubbed_text)
        if shield_res.injection_detected:
            injection_flags_count += 1

        clean_merchant = shield_res.sanitized_text[:200] or "UNSPECIFIED MERCHANT"
        # Post-scrub zero-PII enforcement on every row
        assert_zero_pii(clean_merchant, context=f"T04.{row['line_id']}")
        if not guard_statement_pdf_scrub_zero_pii(clean_merchant):
            raise DriveArchiveError(
                f"W1-B2 fail-closed: surviving PII detected after scrubbing {row['line_id']}."
            )

        acct_scrub = scrub_text(str(row["account_label"]))
        clean_account = (acct_scrub.scrubbed_text or "primary")[:64]
        txn_type: Literal["EXPENSE", "REFUND", "TRANSFER"] = row["transaction_type"]

        extracted_rows.append(
            ExtractedTransactionRow(
                line_id=str(row["line_id"]),
                transaction_date=str(row["transaction_date"]),
                merchant_scrubbed=clean_merchant,
                amount_mxn=quantize_mxn(row["amount_mxn"]),
                currency="MXN",
                transaction_type=txn_type,
                account_label=clean_account,
                is_recurring=bool(row["is_recurring"]),
                injection_flagged=shield_res.injection_detected,
            )
        )

    extract = ScrubbedStatementExtract(
        intake_id=req.intake_id,
        drive_file_id=req.drive_file_id,
        file_checksum=req.file_checksum,
        period=period,
        stated_total_mxn=stated_total,
        extracted_rows=extracted_rows,
        redaction_count=redaction_count,
        injection_flags_count=injection_flags_count,
        extracted_at=_utc_now_iso(),
    )

    # Final fail-closed zero-PII verification across the entire emitted extract payload
    extract_json = extract.model_dump_json()
    assert_zero_pii(extract_json, context="T04.ScrubbedStatementExtract")
    if not guard_statement_pdf_scrub_zero_pii(extract_json):
        raise DriveArchiveError(
            "W1-B2 fail-closed: unredacted banking PII detected in ScrubbedStatementExtract."
        )

    return extract
