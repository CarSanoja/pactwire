"""Pactwire: E2E encrypted P2P pairing and bilateral signoff protocol for personal AI agents."""

from __future__ import annotations

from pactwire._version import __version__
from pactwire.crypto import (
    CryptoProtocolError,
    EncryptedChannel,
    HandshakeBundle,
    HandshakePeer,
    IdentityKeypair,
    WireEnvelope,
    generate_invite_code,
)
from pactwire.firewall import DisclosureContract, DisclosureFirewall, FirewallDecision
from pactwire.ledger import AuditLedger, LedgerEntry
from pactwire.mcp_server import PactwireMCPServer
from pactwire.pact import BilateralReceipt, HumanSignoff, PactProposal, verify_receipt
from pactwire.redteam import run_redteam_suite
from pactwire.relay import BlindRelayStore, RelayClient, create_blind_relay_server
from pactwire.session import FirewallBlockedError, PactSession
from pactwire.ui import create_workbench_server

__all__ = [
    "AuditLedger",
    "BilateralReceipt",
    "BlindRelayStore",
    "CryptoProtocolError",
    "DisclosureContract",
    "DisclosureFirewall",
    "EncryptedChannel",
    "FirewallBlockedError",
    "FirewallDecision",
    "HandshakeBundle",
    "HandshakePeer",
    "HumanSignoff",
    "IdentityKeypair",
    "LedgerEntry",
    "PactProposal",
    "PactSession",
    "PactwireMCPServer",
    "RelayClient",
    "WireEnvelope",
    "__version__",
    "create_blind_relay_server",
    "create_workbench_server",
    "generate_invite_code",
    "run_redteam_suite",
    "verify_receipt",
]
