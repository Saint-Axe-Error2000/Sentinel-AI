import type { AnalysisReport, AnalyzeInput, Language } from "@shared/types";
import type { DemoScenario } from "@shared/demos";

export interface IntegrationStatus {
  gemini: { configured: boolean; model: string };
  googleSafeBrowsing: { configured: boolean };
  virusTotal: { configured: boolean };
  persistence: { mode: string; note: string };
}

export async function fetchIntegrations(): Promise<IntegrationStatus> {
  const res = await fetch("/api/integrations");
  if (!res.ok) throw new Error("Failed to load integration status");
  return res.json();
}

export async function fetchDemos(): Promise<DemoScenario[]> {
  const res = await fetch("/api/demos");
  if (!res.ok) throw new Error("Failed to load demo scenarios");
  const data = await res.json();
  return data.demos;
}

export async function runAnalysisApi(input: AnalyzeInput, file?: File): Promise<AnalysisReport> {
  let res: Response;
  if (file) {
    const form = new FormData();
    form.append("payload", JSON.stringify(input));
    form.append("file", file);
    res = await fetch("/api/analyze", { method: "POST", body: form });
  } else {
    res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input),
    });
  }

  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.message || data.error || "Analysis failed");
  }
  return data.report;
}

export async function fetchHistory(severity = "all", q = ""): Promise<AnalysisReport[]> {
  const params = new URLSearchParams();
  if (severity) params.set("severity", severity);
  if (q) params.set("q", q);
  const res = await fetch(`/api/history?${params.toString()}`);
  if (!res.ok) throw new Error("Failed to load history");
  const data = await res.json();
  return data.items;
}

export async function deleteHistoryItem(id: string): Promise<void> {
  const res = await fetch(`/api/history/${encodeURIComponent(id)}`, { method: "DELETE" });
  if (!res.ok) throw new Error("Failed to delete report");
}

export async function askAdvisorApi(
  analysisId: string,
  question: string,
  language: Language
): Promise<{ available: boolean; answer: string }> {
  const res = await fetch("/api/advisor/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ analysisId, question, language }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Advisor request failed");
  return data;
}