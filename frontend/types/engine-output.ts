// Generated from schema/engine-output.schema.json. Do not edit manually.
import { z } from "zod";

export const U64StringSchema = z.string().regex(/^(0|[1-9][0-9]*)$/).max(20);
export const Hex64Schema = z.string().regex(/^[0-9a-f]{16}$/);

export const RuleStatusSchema = z.enum(["EVALUATED", "INSUFFICIENT_DATA", "DISABLED", "UNAVAILABLE"]);
export const SeveritySchema = z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]);

export const AlertEvidenceSchema = z.object({
  summary: z.string(),
  totalRelatedFlows: z.number().int().nonnegative(),
  totalRelatedPackets: z.number().int().nonnegative(),
  evidenceTruncated: z.boolean(),
  sampleFrameNumbers: z.array(z.number().int().positive()),
});

export const DetectionAlertSchema = z.object({
  alertId: z.string(),
  fingerprint: z.string(),
  type: z.string(),
  severity: SeveritySchema,
  ruleName: z.string(),
  timestampUs: z.number().int(),
  windowStartUs: z.number().int(),
  windowEndUs: z.number().int(),
  srcIp: z.string().nullable(),
  dstIp: z.string().nullable(),
  threshold: z.number(),
  observedValue: z.number(),
  confidence: z.number().nullable(),
  explanation: z.string(),
  wiresharkFilter: z.string(),
  allowlisted: z.boolean(),
  allowlistEntry: z.string().nullable(),
  detectionSource: z.string(),
  evidence: AlertEvidenceSchema,
  attack: z.record(z.any()).nullable().optional(),
});

export const NetSentryEngineOutputSchema = z.object({
  schemaVersion: z.string(),
  engineVersion: z.string(),
  rulesVersion: z.string(),
  configUsed: z.object({
    enabled: z.boolean(),
    maxAlerts: z.number().int().nonnegative(),
    maxEvidencePackets: z.number().int().positive(),
    outOfOrderToleranceMs: z.number().int().nonnegative(),
    internalCidrs: z.array(z.string()),
  }),
  captureInfo: z.object({
    inputFile: z.string(),
    linkType: z.number().int().nonnegative(),
    snaplen: z.number().int().nonnegative(),
    firstPacketUs: z.number().int().nullable(),
    lastPacketUs: z.number().int().nullable(),
    lateEvents: z.number().int().nonnegative(),
    evictedEvents: z.number().int().nonnegative(),
  }),
  packetStats: z.object({
    totalPackets: z.number().int().nonnegative(),
    totalBytes: z.number().int().nonnegative(),
    tcpPackets: z.number().int().nonnegative(),
    udpPackets: z.number().int().nonnegative(),
    forwardedPackets: z.number().int().nonnegative(),
    droppedPackets: z.number().int().nonnegative(),
  }),
  protocolStats: z.object({
    tcp: z.number().int().nonnegative(),
    udp: z.number().int().nonnegative(),
    other: z.number().int().nonnegative(),
  }),
  flows: z.array(z.any()),
  flowsTruncated: z.boolean().nullable(),
  applications: z.array(z.object({ name: z.string(), count: z.number().int().nonnegative() })),
  timeSeries: z.array(z.object({ bucketStartUs: z.number().int(), packets: z.number().int().nonnegative(), bytes: z.number().int().nonnegative() })),
  ruleResults: z.array(z.object({
    type: z.string(),
    status: RuleStatusSchema,
    reason: z.string(),
    evaluatedEvents: z.number().int().nonnegative(),
    alertsGenerated: z.number().int().nonnegative(),
  })),
  alerts: z.array(DetectionAlertSchema),
  errors: z.array(z.string()),
  unsupportedFeatures: z.array(z.string()),
  captureContext: z.record(z.any()).nullable().optional(),
  topTalkers: z.record(z.any()).nullable().optional(),
  accuracySummary: z.record(z.any()).nullable().optional(),
  attackFramework: z.record(z.any()).nullable().optional(),
});

export type NetSentryEngineOutput = z.infer<typeof NetSentryEngineOutputSchema>;
