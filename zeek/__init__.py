"""Zeek-native log ingestion and zeek_v1 normalization package.

Completely decoupled from ThreatLens NSL-KDD schemas, models, and FastAPI/SQLite runtime.
"""

from zeek.collector import ZeekCollectorConfig, ZeekLogCollector, load_historical_capture
from zeek.normalizer import ZeekNormalizer, ZeekNormalizerConfig
from zeek.parser import parse_zeek_line, parse_zeek_lines, parse_zeek_timestamp
from zeek.schemas import (
    CollectorCheckpoint,
    CollectorDiagnostics,
    EnrichmentAudit,
    FileCheckpointState,
    HostWindowDiagnostics,
    IngestionStamp,
    NormalizerDiagnostics,
    NormalizedZeekFlow,
    NormalizedZeekHostWindow,
    ParsedConnRecord,
    ParsedDnsRecord,
    ParsedQuicRecord,
    ParsedSslRecord,
    ParsedX509Record,
    ZeekEventMetadata,
    ZeekFlowFeatures,
    ZeekHostWindowFeatures,
    ZeekHostWindowMetadata,
    ZeekPollBatch,
)
from zeek.windowing import ZeekHostWindowAggregator, ZeekHostWindowConfig

__all__ = [
    "CollectorCheckpoint",
    "CollectorDiagnostics",
    "EnrichmentAudit",
    "FileCheckpointState",
    "HostWindowDiagnostics",
    "IngestionStamp",
    "NormalizerDiagnostics",
    "NormalizedZeekFlow",
    "NormalizedZeekHostWindow",
    "ParsedConnRecord",
    "ParsedDnsRecord",
    "ParsedQuicRecord",
    "ParsedSslRecord",
    "ParsedX509Record",
    "ZeekCollectorConfig",
    "ZeekEventMetadata",
    "ZeekFlowFeatures",
    "ZeekHostWindowAggregator",
    "ZeekHostWindowConfig",
    "ZeekHostWindowFeatures",
    "ZeekHostWindowMetadata",
    "ZeekLogCollector",
    "ZeekNormalizer",
    "ZeekNormalizerConfig",
    "ZeekPollBatch",
    "load_historical_capture",
    "parse_zeek_line",
    "parse_zeek_lines",
    "parse_zeek_timestamp",
]
