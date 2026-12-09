import { NetSentryEngineOutputSchema, type NetSentryEngineOutput } from "@/types/engine-output";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export interface HealthResponse {
  status: string;
  engine_available: boolean;
  rules_config_available: boolean;
  max_upload_bytes: number;
  max_concurrent_jobs: number;
}

export interface AnalysisSummary {
  id: string;
  filename: string;
  created_at: string;
  status: "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED";
  workers: number;
  packet_count: number | null;
  alert_count: number | null;
  error_summary: string | null;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch(`${API_BASE}/api/health`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Health check failed (${res.status})`);
  return res.json();
}

export async function uploadPcap(file: File, workers: number): Promise<AnalysisSummary> {
  const form = new FormData();
  form.append("file", file);
  form.append("workers", String(workers));
  const res = await fetch(`${API_BASE}/api/analyses`, { method: "POST", body: form });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: `Upload failed (${res.status})` }));
    throw new Error(err.detail || `Upload failed (${res.status})`);
  }
  return res.json();
}

export async function listAnalyses(): Promise<AnalysisSummary[]> {
  const res = await fetch(`${API_BASE}/api/analyses`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to list analyses (${res.status})`);
  const data = await res.json();
  return data.items || [];
}

export async function getAnalysis(id: string): Promise<AnalysisSummary> {
  const res = await fetch(`${API_BASE}/api/analyses/${id}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to fetch analysis (${res.status})`);
  return res.json();
}

export async function getReport(id: string): Promise<NetSentryEngineOutput> {
  const res = await fetch(`${API_BASE}/api/analyses/${id}/report`, { cache: "no-store" });
  if (!res.ok) throw new Error(`Failed to fetch report (${res.status})`);
  const raw = await res.json();
  return NetSentryEngineOutputSchema.parse(raw);
}

export async function deleteAnalysis(id: string): Promise<void> {
  const res = await fetch(`${API_BASE}/api/analyses/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error(`Failed to delete analysis (${res.status})`);
}

export function getDownloadUrl(id: string): string {
  return `${API_BASE}/api/analyses/${id}/download`;
}

export function getFlowsCsvUrl(id: string): string {
  return `${API_BASE}/api/analyses/${id}/flows/export.csv`;
}

export function getAlertsCsvUrl(id: string): string {
  return `${API_BASE}/api/analyses/${id}/alerts/export.csv`;
}

export async function analyzeSampleCapture(workers = 4): Promise<AnalysisSummary> {
  const res = await fetch("/sample/sample-capture.pcap");
  if (!res.ok) throw new Error("Bundled sample capture not available");
  const blob = await res.blob();
  const file = new File([blob], "sample-capture.pcap", { type: "application/octet-stream" });
  return uploadPcap(file, workers);
}
