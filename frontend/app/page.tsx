"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileUp,
  History,
  Info,
  Loader2,
  Search,
  Settings,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  analyzeSampleCapture,
  deleteAnalysis,
  fetchHealth,
  getAlertsCsvUrl,
  getAnalysis,
  getDownloadUrl,
  getFlowsCsvUrl,
  getReport,
  listAnalyses,
  uploadPcap,
  type AnalysisSummary,
  type HealthResponse,
} from "@/lib/api";
import type { NetSentryEngineOutput } from "@/types/engine-output";

type Tab = "overview" | "flows" | "upload" | "analyses" | "alerts" | "methodology" | "settings" | "about";
type AlertItem = NetSentryEngineOutput["alerts"][number];

const SEV_COLORS: Record<string, string> = {
  CRITICAL: "#ef4444",
  HIGH: "#f97316",
  MEDIUM: "#f59e0b",
  LOW: "#38bdf8",
};

export default function NetSentryApp() {
  const [tab, setTab] = useState<Tab>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [analyses, setAnalyses] = useState<AnalysisSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [report, setReport] = useState<NetSentryEngineOutput | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Upload state
  const [file, setFile] = useState<File | null>(null);
  const [workers, setWorkers] = useState<number>(4);
  const [uploading, setUploading] = useState(false);
  const [activeJob, setActiveJob] = useState<AnalysisSummary | null>(null);

  // Alerts filter state
  const [search, setSearch] = useState("");
  const [sevFilter, setSevFilter] = useState("ALL");
  const [ruleFilter, setRuleFilter] = useState("ALL");
  const [selectedAlert, setSelectedAlert] = useState<AlertItem | null>(null);

  const refreshAll = useCallback(async () => {
    try {
      const [h, list] = await Promise.all([fetchHealth(), listAnalyses()]);
      setHealth(h);
      setAnalyses(list);
      setError(null);
      if (!selectedId) {
        const firstDone = list.find((a) => a.status === "COMPLETED");
        if (firstDone) setSelectedId(firstDone.id);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Backend unreachable");
    }
  }, [selectedId]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!selectedId) {
      setReport(null);
      return;
    }
    getReport(selectedId)
      .then(setReport)
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load report"));
  }, [selectedId]);

  // Poll active job
  useEffect(() => {
    if (!activeJob || activeJob.status === "COMPLETED" || activeJob.status === "FAILED") return;
    const timer = setInterval(async () => {
      try {
        const updated = await getAnalysis(activeJob.id);
        setActiveJob(updated);
        if (updated.status === "COMPLETED") {
          setSelectedId(updated.id);
          await refreshAll();
          setTab("overview");
        } else if (updated.status === "FAILED") {
          await refreshAll();
        }
      } catch {
        // ignore transient poll error
      }
    }, 600);
    return () => clearInterval(timer);
  }, [activeJob, refreshAll]);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const job = await uploadPcap(file, workers);
      setActiveJob(job);
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await deleteAnalysis(id);
      if (selectedId === id) {
        setSelectedId(null);
        setReport(null);
      }
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    }
  };

  const filteredAlerts = useMemo(() => {
    if (!report) return [];
    return report.alerts.filter((a) => {
      if (sevFilter !== "ALL" && a.severity !== sevFilter) return false;
      if (ruleFilter !== "ALL" && a.type !== ruleFilter) return false;
      if (search) {
        const q = search.toLowerCase();
        const hay = `${a.alertId} ${a.srcIp || ""} ${a.dstIp || ""} ${a.explanation}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, sevFilter, ruleFilter, search]);

  const severityChartData = useMemo(() => {
    if (!report) return [];
    const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const a of report.alerts) counts[a.severity] = (counts[a.severity] || 0) + 1;
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [report]);

  const ruleChartData = useMemo(() => {
    if (!report) return [];
    return report.ruleResults.map((r) => ({ name: r.type, alerts: r.alertsGenerated }));
  }, [report]);

  const navItems: { id: Tab; label: string; icon: React.ReactNode }[] = [
    { id: "overview", label: "Overview", icon: <Activity className="w-4 h-4" /> },
    { id: "flows", label: "Flows", icon: <Activity className="w-4 h-4" /> },
    { id: "upload", label: "Upload PCAP", icon: <FileUp className="w-4 h-4" /> },
    { id: "analyses", label: "Analyses", icon: <History className="w-4 h-4" /> },
    { id: "alerts", label: "Alerts", icon: <ShieldAlert className="w-4 h-4" /> },
    { id: "methodology", label: "Methodology", icon: <Info className="w-4 h-4" /> },
    { id: "settings", label: "Settings", icon: <Settings className="w-4 h-4" /> },
    { id: "about", label: "About NetSentry", icon: <Info className="w-4 h-4" /> },
  ];

  return (
    <div className="flex min-h-screen bg-[#0b1120] text-slate-100">
      {/* Sidebar */}
      <aside className="w-60 border-r border-slate-800 bg-[#0f172a] p-4 flex flex-col justify-between">
        <div>
          <div className="flex items-center gap-2 px-2 py-3 mb-6">
            <ShieldAlert className="w-6 h-6 text-cyan-400" />
            <span className="font-semibold text-lg tracking-tight">NetSentry</span>
          </div>
          <nav className="space-y-1">
            {navItems.map((n) => (
              <button
                key={n.id}
                onClick={() => setTab(n.id)}
                className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition ${
                  tab === n.id
                    ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                    : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/60"
                }`}
              >
                {n.icon}
                {n.label}
              </button>
            ))}
          </nav>
        </div>
        <div className="text-xs text-slate-500 px-2 pt-4 border-t border-slate-800">
          <div className="flex items-center gap-1.5">
            <span className={`w-2 h-2 rounded-full ${health?.engine_available ? "bg-emerald-400" : "bg-red-400"}`} />
            <span>{health?.engine_available ? "C++ Engine Ready" : "Engine Offline"}</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-6 overflow-y-auto">
        {error && (
          <div className="mb-4 p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-300 text-sm flex items-center justify-between">
            <span>{error}</span>
            <button onClick={() => setError(null)}><X className="w-4 h-4" /></button>
          </div>
        )}

        {tab === "overview" && (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <div>
                <h1 className="text-2xl font-semibold">Security Overview</h1>
                <p className="text-sm text-slate-400">
                  {selectedId ? `Active Analysis: ${selectedId}` : "Upload a PCAP to begin"}
                </p>
              </div>
              {selectedId && (
                <a
                  href={getDownloadUrl(selectedId)}
                  className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm border border-slate-700"
                >
                  <Download className="w-4 h-4" /> Download JSON
                </a>
              )}
            </div>

            {!report ? (
              <div className="p-10 rounded-xl border border-slate-800 bg-[#0f172a] text-center space-x-3">
                <p className="text-slate-300 mb-4">No completed analysis selected.</p>
                <button
                  onClick={() => setTab("upload")}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-sm font-medium"
                >
                  Upload PCAP
                </button>
                <button
                  onClick={async () => {
                    try {
                      const job = await analyzeSampleCapture(4);
                      setActiveJob(job);
                      await refreshAll();
                    } catch (e) {
                      setError(e instanceof Error ? e.message : "Sample failed");
                    }
                  }}
                  className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-medium"
                >
                  Analyze sample capture (Bundled synthetic sample)
                </button>
              </div>
            ) : (
              <>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                  <div className="p-4 rounded-xl border border-slate-800 bg-[#0f172a]">
                    <div className="text-xs text-slate-400">Total Packets</div>
                    <div className="text-2xl font-semibold mt-1">{report.packetStats.totalPackets}</div>
                  </div>
                  <div className="p-4 rounded-xl border border-slate-800 bg-[#0f172a]">
                    <div className="text-xs text-slate-400">Total Alerts</div>
                    <div className="text-2xl font-semibold mt-1 text-amber-400">{report.alerts.length}</div>
                  </div>
                  <div className="p-4 rounded-xl border border-slate-800 bg-[#0f172a]">
                    <div className="text-xs text-slate-400">Evaluated Rules</div>
                    <div className="text-2xl font-semibold mt-1 text-emerald-400">
                      {report.ruleResults.filter((r) => r.status === "EVALUATED").length} / {report.ruleResults.length}
                    </div>
                  </div>
                  <div className="p-4 rounded-xl border border-slate-800 bg-[#0f172a]">
                    <div className="text-xs text-slate-400">TCP / UDP</div>
                    <div className="text-2xl font-semibold mt-1">
                      {report.protocolStats.tcp} / {report.protocolStats.udp}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  <div className="p-4 rounded-xl border border-slate-800 bg-[#0f172a]">
                    <h2 className="text-sm font-medium text-slate-300 mb-4">Alerts by Rule</h2>
                    <div className="h-64">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={ruleChartData}>
                          <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                          <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                          <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                          <Bar dataKey="alerts" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  </div>

                  <div className="p-4 rounded-xl border border-slate-800 bg-[#0f172a]">
                    <h2 className="text-sm font-medium text-slate-300 mb-4">Alerts by Severity</h2>
                    <div className="h-64">
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie data={severityChartData} dataKey="value" nameKey="name" outerRadius={80} label>
                            {severityChartData.map((entry) => (
                              <Cell key={entry.name} fill={SEV_COLORS[entry.name] || "#64748b"} />
                            ))}
                          </Pie>
                          <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>
                  </div>
                </div>

                <div className="p-4 rounded-xl border border-slate-800 bg-[#0f172a] text-xs text-slate-400 flex flex-wrap justify-between gap-2">
                  <span>
                    <strong className="text-slate-200">Capture visibility:</strong> Capture point unknown (classic PCAP does not record interface).
                  </span>
                  <span>
                    Flows: <strong className="text-emerald-400">{report.flows.length}</strong> | Applications: <strong className="text-emerald-400">{report.applications.length}</strong> | Time buckets: <strong className="text-emerald-400">{report.timeSeries.length}</strong>
                  </span>
                </div>
              </>
            )}
          </div>
        )}

        {tab === "flows" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <h1 className="text-2xl font-semibold">Observed Flows ({report?.flows.length ?? 0})</h1>
              {selectedId && (
                <a
                  href={getFlowsCsvUrl(selectedId)}
                  className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm border border-slate-700"
                >
                  <Download className="w-4 h-4" /> Export Flows CSV
                </a>
              )}
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0f172a] overflow-hidden">
              <table className="w-full text-sm text-left">
                <thead className="bg-slate-900/80 text-slate-400 text-xs uppercase">
                  <tr>
                    <th className="px-4 py-3">Flow ID</th>
                    <th className="px-4 py-3">Source</th>
                    <th className="px-4 py-3">Destination</th>
                    <th className="px-4 py-3">Proto</th>
                    <th className="px-4 py-3">Packets</th>
                    <th className="px-4 py-3">Bytes</th>
                    <th className="px-4 py-3">App (heuristic)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {(report?.flows ?? []).slice(0, 100).map((f) => (
                    <tr key={f.flowId} className="hover:bg-slate-800/40">
                      <td className="px-4 py-2 font-mono text-xs">{f.flowId}</td>
                      <td className="px-4 py-2 font-mono text-xs">{f.srcIp}:{f.srcPort}</td>
                      <td className="px-4 py-2 font-mono text-xs">{f.dstIp}:{f.dstPort}</td>
                      <td className="px-4 py-2 font-mono text-xs">{f.protocol === 6 ? "TCP" : f.protocol === 17 ? "UDP" : f.protocol}</td>
                      <td className="px-4 py-2">{f.packets}</td>
                      <td className="px-4 py-2">{f.bytes}</td>
                      <td className="px-4 py-2">{f.application}</td>
                    </tr>
                  ))}
                  {(!report || report.flows.length === 0) && (
                    <tr><td colSpan={7} className="px-4 py-8 text-center text-slate-500">No flows in selected analysis.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "methodology" && (
          <div className="max-w-2xl space-y-4">
            <h1 className="text-2xl font-semibold">How NetSentry Measures</h1>
            <div className="p-5 rounded-xl border border-slate-800 bg-[#0f172a] text-sm text-slate-300 space-y-3">
              <p><strong>Bytes:</strong> Captured bytes (`incl_len`) and original bytes (`orig_len`) are tracked separately; Ethernet FCS inclusion is unknown.</p>
              <p><strong>Classification:</strong> Transport counts use `header_parse`; application labels use `port_heuristic`.</p>
              <p><strong>Capture Visibility:</strong> Classic PCAP files do not record whether the capture was taken on a physical or virtual/tunnel interface.</p>
            </div>
          </div>
        )}

        {tab === "upload" && (
          <div className="max-w-xl space-y-6">
            <h1 className="text-2xl font-semibold">Upload PCAP Capture</h1>
            <form onSubmit={handleUpload} className="p-6 rounded-xl border border-slate-800 bg-[#0f172a] space-y-4">
              <div>
                <label className="block text-sm text-slate-300 mb-2">Classic PCAP File (.pcap)</label>
                <input
                  type="file"
                  accept=".pcap"
                  onChange={(e) => setFile(e.target.files?.[0] || null)}
                  className="block w-full text-sm text-slate-300 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:bg-slate-800 file:text-cyan-300 hover:file:bg-slate-700"
                />
                {file && (
                  <p className="text-xs text-slate-400 mt-1">
                    Selected: {file.name} ({(file.size / 1024).toFixed(1)} KB)
                  </p>
                )}
              </div>

              <div>
                <label className="block text-sm text-slate-300 mb-2">Engine Workers</label>
                <select
                  value={workers}
                  onChange={(e) => setWorkers(Number(e.target.value))}
                  className="w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-sm"
                >
                  {[1, 2, 4, 8].map((w) => (
                    <option key={w} value={w}>{w} worker{w > 1 ? "s" : ""}</option>
                  ))}
                </select>
              </div>

              <button
                type="submit"
                disabled={!file || uploading}
                className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-sm font-medium flex items-center justify-center gap-2"
              >
                {uploading ? <Loader2 className="w-4 h-4 animate-spin" /> : <FileUp className="w-4 h-4" />}
                Start Analysis
              </button>
            </form>

            {activeJob && (
              <div className="p-4 rounded-xl border border-slate-800 bg-[#0f172a] text-sm space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-medium">{activeJob.filename}</span>
                  <span className="text-cyan-400 font-mono">{activeJob.status}</span>
                </div>
                <div className="text-xs text-slate-400">ID: {activeJob.id} | Workers: {activeJob.workers}</div>
                {activeJob.error_summary && <div className="text-xs text-red-400">{activeJob.error_summary}</div>}
              </div>
            )}
          </div>
        )}

        {tab === "analyses" && (
          <div className="space-y-4">
            <h1 className="text-2xl font-semibold">Analysis History</h1>
            <div className="rounded-xl border border-slate-800 bg-[#0f172a] overflow-hidden">
              <table className="w-full text-sm text-left">
                <thead className="bg-slate-900/80 text-slate-400 text-xs uppercase">
                  <tr>
                    <th className="px-4 py-3">Filename</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Packets</th>
                    <th className="px-4 py-3">Alerts</th>
                    <th className="px-4 py-3">Workers</th>
                    <th className="px-4 py-3">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {analyses.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-800/40">
                      <td className="px-4 py-3 font-medium">{a.filename}</td>
                      <td className="px-4 py-3 font-mono text-xs">{a.status}</td>
                      <td className="px-4 py-3">{a.packet_count ?? "—"}</td>
                      <td className="px-4 py-3">{a.alert_count ?? "—"}</td>
                      <td className="px-4 py-3">{a.workers}</td>
                      <td className="px-4 py-3 flex items-center gap-2">
                        {a.status === "COMPLETED" && (
                          <>
                            <button
                              onClick={() => { setSelectedId(a.id); setTab("overview"); }}
                              className="text-cyan-400 hover:underline text-xs"
                            >
                              View
                            </button>
                            <a href={getDownloadUrl(a.id)} className="text-slate-300 hover:underline text-xs">
                              Download
                            </a>
                          </>
                        )}
                        <button onClick={() => handleDelete(a.id)} className="text-red-400 hover:text-red-300">
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </td>
                    </tr>
                  ))}
                  {analyses.length === 0 && (
                    <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">No analyses yet.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "alerts" && (
          <div className="space-y-4">
            <h1 className="text-2xl font-semibold">Detected Alerts</h1>
            <div className="flex flex-wrap gap-3">
              <div className="relative flex-1 min-w-[200px]">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search IP, ID, or explanation..."
                  className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#0f172a] border border-slate-800 text-sm"
                />
              </div>
              <select
                value={sevFilter}
                onChange={(e) => setSevFilter(e.target.value)}
                className="rounded-lg bg-[#0f172a] border border-slate-800 px-3 py-2 text-sm"
              >
                <option value="ALL">All Severities</option>
                {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <select
                value={ruleFilter}
                onChange={(e) => setRuleFilter(e.target.value)}
                className="rounded-lg bg-[#0f172a] border border-slate-800 px-3 py-2 text-sm"
              >
                <option value="ALL">All Rules</option>
                {["PORT_SCAN", "TRAFFIC_SPIKE", "DNS_ANOMALY", "CONNECTION_BURST", "BEACONING", "UNUSUAL_OUTBOUND"].map((r) => (
                  <option key={r} value={r}>{r}</option>
                ))}
              </select>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#0f172a] overflow-hidden">
              <table className="w-full text-sm text-left">
                <thead className="bg-slate-900/80 text-slate-400 text-xs uppercase">
                  <tr>
                    <th className="px-4 py-3">ID</th>
                    <th className="px-4 py-3">Rule</th>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3">Source</th>
                    <th className="px-4 py-3">Destination</th>
                    <th className="px-4 py-3">Observed / Thr</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {filteredAlerts.map((a) => (
                    <tr
                      key={a.fingerprint}
                      onClick={() => setSelectedAlert(a)}
                      className="hover:bg-slate-800/50 cursor-pointer"
                    >
                      <td className="px-4 py-3 font-mono text-xs">{a.alertId}</td>
                      <td className="px-4 py-3">{a.type}</td>
                      <td className="px-4 py-3 font-medium" style={{ color: SEV_COLORS[a.severity] }}>{a.severity}</td>
                      <td className="px-4 py-3 font-mono text-xs">{a.srcIp || "global"}</td>
                      <td className="px-4 py-3 font-mono text-xs">{a.dstIp || "multi/none"}</td>
                      <td className="px-4 py-3 font-mono text-xs">{a.observedValue} / {a.threshold}</td>
                    </tr>
                  ))}
                  {filteredAlerts.length === 0 && (
                    <tr><td colSpan={6} className="px-4 py-8 text-center text-slate-500">No matching alerts.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "settings" && (
          <div className="max-w-lg space-y-4">
            <h1 className="text-2xl font-semibold">System Settings</h1>
            <div className="p-5 rounded-xl border border-slate-800 bg-[#0f172a] space-y-3 text-sm">
              <div className="flex justify-between">
                <span className="text-slate-400">Backend Status</span>
                <span className="text-emerald-400 flex items-center gap-1"><CheckCircle2 className="w-4 h-4" /> {health?.status || "unknown"}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">C++ Engine Available</span>
                <span>{health?.engine_available ? "Yes" : "No"}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Max Upload Size</span>
                <span>{health ? `${(health.max_upload_bytes / (1024 * 1024)).toFixed(0)} MiB` : "—"}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Max Concurrent Jobs</span>
                <span>{health?.max_concurrent_jobs ?? "—"}</span>
              </div>
            </div>
          </div>
        )}

        {tab === "about" && (
          <div className="max-w-2xl space-y-4">
            <h1 className="text-2xl font-semibold">About NetSentry</h1>
            <div className="p-5 rounded-xl border border-slate-800 bg-[#0f172a] text-sm text-slate-300 space-y-3">
              <p>
                NetSentry is an authorised offline network traffic analysis and anomaly detection platform
                combining a C++17 DPI engine, FastAPI backend, SQLite history, and Next.js dashboard.
              </p>
              <p className="text-amber-300 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4" />
                Alerts indicate potentially unusual behaviour requiring investigation; they do not establish malicious intent.
              </p>
            </div>
          </div>
        )}

        {/* Alert Detail Drawer */}
        {selectedAlert && (
          <div className="fixed inset-0 bg-black/60 flex justify-end z-50" onClick={() => setSelectedAlert(null)}>
            <div
              className="w-full max-w-lg bg-[#0f172a] border-l border-slate-800 p-6 overflow-y-auto space-y-4"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold">{selectedAlert.alertId} — {selectedAlert.type}</h2>
                <button onClick={() => setSelectedAlert(null)}><X className="w-5 h-5" /></button>
              </div>
              <p className="text-sm text-slate-300">{selectedAlert.explanation}</p>
              <div className="text-xs font-mono bg-slate-900 p-3 rounded-lg border border-slate-800 space-y-1">
                <div>Fingerprint: {selectedAlert.fingerprint}</div>
                <div>Source: {selectedAlert.srcIp || "global"} → Destination: {selectedAlert.dstIp || "multi/none"}</div>
                <div>Observed: {selectedAlert.observedValue} | Threshold: {selectedAlert.threshold}</div>
                <div>Allowlisted: {selectedAlert.allowlisted ? `Yes (${selectedAlert.allowlistEntry})` : "No"}</div>
              </div>
              <div>
                <div className="text-xs text-slate-400 mb-1">Evidence Summary</div>
                <div className="text-sm">{selectedAlert.evidence.summary}</div>
              </div>
              <div>
                <div className="text-xs text-slate-400 mb-1">Sample Frames ({selectedAlert.evidence.sampleFrameNumbers.length}/{selectedAlert.evidence.totalRelatedPackets})</div>
                <div className="text-xs font-mono break-all">{selectedAlert.evidence.sampleFrameNumbers.join(", ")}</div>
              </div>
              <div>
                <div className="text-xs text-slate-400 mb-1">Wireshark Filter</div>
                <div className="text-xs font-mono bg-slate-900 p-2 rounded border border-slate-800 break-all">
                  {selectedAlert.wiresharkFilter}
                </div>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
