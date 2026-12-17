"""Pluggable storage layer for Personal Finance Agent.

Provides local deterministic SQLite/filesystem/in-memory defaults alongside
production Google Cloud / Workspace adapter interfaces:
- Canonical Structured Expense Ledger (`ledger_store.py`)
- Financial Memory Store (`memory_store.py`)
- Personal Notification Portal (`portal_store.py`)
- Expense Spreadsheet (`sheets_store.py`)
"""

from personal_finance_agent.storage.ledger_store import (
    POSTGRESQL_DDL,
    ClosedPeriodError,
    CloudSQLPostgresLedgerAdapter,
    LedgerStoreError,
    LedgerStoreProtocol,
    RollupParityError,
    SQLiteLedgerStore,
    quantize_mxn,
)
from personal_finance_agent.storage.memory_store import (
    MAX_RETENTION_DAYS,
    MAX_RETENTION_MONTHS,
    LocalMemoryStore,
    MemoryStoreProtocol,
    PubSubMemoryConsolidationAdapter,
    normalize_merchant_key,
)
from personal_finance_agent.storage.portal_store import (
    LocalPortalStore,
    PersonalPortalHTTPAdapter,
    PortalDeliveryError,
    PortalStoreProtocol,
)
from personal_finance_agent.storage.sheets_store import (
    GoogleSheetsAdapter,
    LocalSheetsStore,
    SheetsStoreProtocol,
    SheetsSyncError,
)

__all__ = [
    "POSTGRESQL_DDL",
    "ClosedPeriodError",
    "CloudSQLPostgresLedgerAdapter",
    "LedgerStoreError",
    "LedgerStoreProtocol",
    "RollupParityError",
    "SQLiteLedgerStore",
    "quantize_mxn",
    "MAX_RETENTION_DAYS",
    "MAX_RETENTION_MONTHS",
    "LocalMemoryStore",
    "MemoryStoreProtocol",
    "PubSubMemoryConsolidationAdapter",
    "normalize_merchant_key",
    "LocalPortalStore",
    "PersonalPortalHTTPAdapter",
    "PortalDeliveryError",
    "PortalStoreProtocol",
    "GoogleSheetsAdapter",
    "LocalSheetsStore",
    "SheetsStoreProtocol",
    "SheetsSyncError",
]
