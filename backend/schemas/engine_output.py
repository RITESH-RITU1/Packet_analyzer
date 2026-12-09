"""Generated from schema/engine-output.schema.json. Do not edit manually."""
from __future__ import annotations

from typing import Annotated, Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field

U64String = Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$", max_length=20)]
Hex64 = Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]


class ConfigUsed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    maxAlerts: int = Field(ge=0)
    maxEvidencePackets: int = Field(ge=1)
    outOfOrderToleranceMs: int = Field(ge=0)
    internalCidrs: List[str] = Field(default_factory=list)


class CaptureInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    inputFile: str
    linkType: int = Field(ge=0)
    snaplen: int = Field(ge=0)
    firstPacketUs: Optional[int] = None
    lastPacketUs: Optional[int] = None
    lateEvents: int = Field(ge=0)
    evictedEvents: int = Field(ge=0)


class PacketStats(BaseModel):
    model_config = ConfigDict(extra="forbid")
    totalPackets: int = Field(ge=0)
    totalBytes: int = Field(ge=0)
    tcpPackets: int = Field(ge=0)
    udpPackets: int = Field(ge=0)
    forwardedPackets: int = Field(ge=0)
    droppedPackets: int = Field(ge=0)


class ProtocolStats(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tcp: int = Field(ge=0)
    udp: int = Field(ge=0)
    other: int = Field(ge=0)


class FlowRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flowId: int = Field(ge=1)
    srcIp: str
    dstIp: str
    srcPort: int = Field(ge=0, le=65535)
    dstPort: int = Field(ge=0, le=65535)
    protocol: int = Field(ge=0, le=255)
    packets: int = Field(ge=0)
    bytes: int = Field(ge=0)
    bytesUp: Optional[int] = None
    bytesDown: Optional[int] = None
    application: str
    domain: Optional[str] = None


class ApplicationStat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    count: int = Field(ge=0)


class TimeSeriesBucket(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bucketStartUs: int
    packets: int = Field(ge=0)
    bytes: int = Field(ge=0)


class RuleResultModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str
    status: Literal["EVALUATED", "INSUFFICIENT_DATA", "DISABLED", "UNAVAILABLE"]
    reason: str
    evaluatedEvents: int = Field(ge=0)
    alertsGenerated: int = Field(ge=0)


class AlertEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    summary: str
    totalRelatedFlows: int = Field(ge=0)
    totalRelatedPackets: int = Field(ge=0)
    evidenceTruncated: bool
    sampleFrameNumbers: List[int]


class DetectionAlertModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    alertId: str
    fingerprint: str
    type: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    ruleName: str
    timestampUs: int
    windowStartUs: int
    windowEndUs: int
    srcIp: Optional[str] = None
    dstIp: Optional[str] = None
    threshold: float
    observedValue: float
    confidence: Optional[float] = None
    explanation: str
    wiresharkFilter: str
    allowlisted: bool
    allowlistEntry: Optional[str] = None
    detectionSource: str
    evidence: AlertEvidence
    attack: Optional[Dict[str, Any]] = None


class NetSentryEngineOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schemaVersion: str
    engineVersion: str
    rulesVersion: str
    configUsed: ConfigUsed
    captureInfo: CaptureInfo
    packetStats: PacketStats
    protocolStats: ProtocolStats
    flows: List[FlowRecord]
    flowsTruncated: Optional[bool] = None
    applications: List[ApplicationStat]
    timeSeries: List[TimeSeriesBucket]
    ruleResults: List[RuleResultModel]
    alerts: List[DetectionAlertModel]
    errors: List[str]
    unsupportedFeatures: List[str]
    captureContext: Optional[Dict[str, Any]] = None
    topTalkers: Optional[Dict[str, Any]] = None
    accuracySummary: Optional[Dict[str, Any]] = None
    attackFramework: Optional[Dict[str, Any]] = None
