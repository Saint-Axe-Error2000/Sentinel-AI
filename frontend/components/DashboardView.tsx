import React from "react";
import type { AnalysisReport, Language } from "@shared/types";

export const DashboardView: React.FC<{
  history: AnalysisReport[];
  lang: Language;
  onSelectReport: (r: AnalysisReport) => void;
}> = ({ history, lang, onSelectReport }) => {
  const total = history.length;
  const highOrCritical = history.filter((r) => r.risk.severity === "high" || r.risk.severity === "critical").length;
  const avgScore = total > 0 ? Math.round(history.reduce((s, r) => s + r.risk.riskScore, 0) / total) : 0;

  const distribution = ["low", "guarded", "moderate", "high", "critical"].map((sev) => ({
    sev,
    count: history.filter((r) => r.risk.severity === sev).length,
  }));

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="rounded-xl border border-borderSubtle bg-surface p-5">
          <div className="text-xs uppercase text-slate-400">{lang === "fr" ? "Analyses enregistrées" : "Saved Analyses"}</div>
          <div className="text-3xl font-bold text-slate-100 mt-1">{total}</div>
        </div>
        <div className="rounded-xl border border-borderSubtle bg-surface p-5">
          <div className="text-xs uppercase text-slate-400">{lang === "fr" ? "Risque Élevé / Critique" : "High / Critical"}</div>
          <div className="text-3xl font-bold text-orange-400 mt-1">{highOrCritical}</div>
        </div>
        <div className="rounded-xl border border-borderSubtle bg-surface p-5">
          <div className="text-xs uppercase text-slate-400">{lang === "fr" ? "Score moyen" : "Average Risk Score"}</div>
          <div className="text-3xl font-bold text-cyan-300 mt-1">{avgScore}</div>
        </div>
      </div>

      <div className="rounded-xl border border-borderSubtle bg-surface p-5">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-cyan-300 mb-3">
          {lang === "fr" ? "Distribution des sévérités (données réelles sauvegardées)" : "Severity Distribution (Actual Saved Data)"}
        </h3>
        <div className="grid grid-cols-5 gap-2 text-center text-xs">
          {distribution.map((d) => (
            <div key={d.sev} className="rounded-lg bg-surfaceAlt border border-borderSubtle p-3">
              <div className="uppercase text-slate-400">{d.sev}</div>
              <div className="text-xl font-bold text-slate-100 mt-1">{d.count}</div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-borderSubtle bg-surface p-5">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-cyan-300 mb-3">
          {lang === "fr" ? "Activité récente" : "Recent Activity"}
        </h3>
        {history.length === 0 ? (
          <p className="text-sm text-slate-400">
            {lang === "fr"
              ? "Aucune analyse sauvegardée. Utilisez l'Analyseur de Menaces pour commencer."
              : "No saved analyses yet. Open Threat Scanner to begin."}
          </p>
        ) : (
          <div className="space-y-2">
            {history.slice(0, 6).map((item) => (
              <button
                key={item.id}
                onClick={() => onSelectReport(item)}
                className="w-full text-left flex items-center justify-between rounded-lg bg-surfaceAlt border border-borderSubtle px-4 py-3 hover:border-cyan-400/50 transition"
              >
                <div className="truncate pr-4">
                  <div className="text-sm font-medium text-slate-100 truncate">
                    {item.submission.submittedUrl || item.submission.textContent.slice(0, 80) || item.submission.submissionType}
                  </div>
                  <div className="text-xs text-slate-400">
                    {new Date(item.createdAt).toLocaleString()} {item.submission.isDemoData ? "• DEMO DATA" : ""}
                  </div>
                </div>
                <div className="text-right shrink-0">
                  <span className="text-sm font-bold text-cyan-300">{item.risk.riskScore}/100</span>
                  <div className="text-[11px] uppercase text-slate-400">{item.risk.severity}</div>
                </div>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};