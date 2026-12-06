import React, { useEffect, useState } from "react";
import { Activity, Database, History, Search, Settings, Shield } from "lucide-react";
import type { AnalysisReport, AnalyzeInput, Language } from "@shared/types";
import type { DemoScenario } from "@shared/demos";
import { MESSAGES } from "@shared/i18n";
import {
  deleteHistoryItem,
  fetchDemos,
  fetchHistory,
  fetchIntegrations,
  runAnalysisApi,
  type IntegrationStatus,
} from "./api";
import { DashboardView } from "./components/DashboardView";
import { ThreatScanner } from "./components/ThreatScanner";
import { AnalysisReportView } from "./components/AnalysisReportView";
import { AiAdvisorPanel } from "./components/AiAdvisorPanel";
import { HistoryView } from "./components/HistoryView";
import { ThreatIntelView } from "./components/ThreatIntelView";
import { SettingsView } from "./components/SettingsView";

type Tab = "dashboard" | "scanner" | "intel" | "history" | "settings";

export const App: React.FC = () => {
  const [lang, setLang] = useState<Language>("fr");
  const [tab, setTab] = useState<Tab>("scanner");
  const [demos, setDemos] = useState<DemoScenario[]>([]);
  const [history, setHistory] = useState<AnalysisReport[]>([]);
  const [activeReport, setActiveReport] = useState<AnalysisReport | null>(null);
  const [integrations, setIntegrations] = useState<IntegrationStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");

  const t = MESSAGES[lang];

  const refreshHistory = async (sev = severityFilter, q = search) => {
    try {
      const items = await fetchHistory(sev, q);
      setHistory(items);
    } catch {
      // Non-fatal UI load issue
    }
  };

  useEffect(() => {
    fetchDemos().then(setDemos).catch(() => {});
    fetchIntegrations().then(setIntegrations).catch(() => {});
    refreshHistory();
  }, []);

  useEffect(() => {
    refreshHistory(severityFilter, search);
  }, [severityFilter, search]);

  const handleAnalyze = async (input: AnalyzeInput, file?: File) => {
    setLoading(true);
    setError(null);
    try {
      const report = await runAnalysisApi(input, file);
      setActiveReport(report);
      await refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis error");
    } finally {
      setLoading(false);
    }
  };

  const handleDelete = async (id: string) => {
    await deleteHistoryItem(id);
    if (activeReport?.id === id) setActiveReport(null);
    await refreshHistory();
  };

  const navItems: Array<{ id: Tab; label: string; icon: React.ReactNode }> = [
    { id: "dashboard", label: t.navDashboard, icon: <Activity className="w-4 h-4" /> },
    { id: "scanner", label: t.navScanner, icon: <Search className="w-4 h-4" /> },
    { id: "intel", label: t.navIntel, icon: <Database className="w-4 h-4" /> },
    { id: "history", label: t.navHistory, icon: <History className="w-4 h-4" /> },
    { id: "settings", label: t.navSettings, icon: <Settings className="w-4 h-4" /> },
  ];

  return (
    <div className="min-h-screen bg-midnight text-slate-100 flex flex-col">
      <header className="border-b border-borderSubtle bg-surface/90 backdrop-blur sticky top-0 z-20">
        <div className="max-w-7xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-cyan-500/15 border border-cyan-500/40 text-cyan-300">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="font-bold tracking-wider text-sm text-slate-100">{t.appName}</div>
              <div className="text-xs text-slate-400">{t.tagline}</div>
            </div>
          </div>

          <nav className="flex flex-wrap gap-1.5">
            {navItems.map((n) => (
              <button
                key={n.id}
                onClick={() => setTab(n.id)}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                  tab === n.id
                    ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                    : "text-slate-300 hover:bg-surfaceAlt"
                }`}
              >
                {n.icon}
                {n.label}
              </button>
            ))}
          </nav>
        </div>
      </header>

      <main className="max-w-7xl w-full mx-auto px-4 py-6 flex-1 space-y-6">
        {tab === "dashboard" && (
          <DashboardView
            history={history}
            lang={lang}
            onSelectReport={(r) => {
              setActiveReport(r);
              setTab("scanner");
            }}
          />
        )}

        {tab === "scanner" && (
          <div className="space-y-6">
            <ThreatScanner lang={lang} demos={demos} loading={loading} error={error} onSubmit={handleAnalyze} />
            {activeReport && (
              <div className="space-y-5 pt-2 border-t border-borderSubtle">
                <AnalysisReportView report={activeReport} lang={lang} />
                <AiAdvisorPanel report={activeReport} lang={lang} />
              </div>
            )}
          </div>
        )}

        {tab === "intel" && <ThreatIntelView history={history} lang={lang} />}

        {tab === "history" && (
          <HistoryView
            items={history}
            lang={lang}
            search={search}
            severityFilter={severityFilter}
            onSearchChange={setSearch}
            onSeverityChange={setSeverityFilter}
            onOpen={(r) => {
              setActiveReport(r);
              setTab("scanner");
            }}
            onDelete={handleDelete}
          />
        )}

        {tab === "settings" && (
          <SettingsView lang={lang} onLangChange={setLang} integrations={integrations} />
        )}
      </main>
    </div>
  );
};