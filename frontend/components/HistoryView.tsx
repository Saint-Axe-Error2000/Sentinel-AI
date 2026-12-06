import React from "react";
import { Trash2 } from "lucide-react";
import type { AnalysisReport, Language } from "@shared/types";

export const HistoryView: React.FC<{
  items: AnalysisReport[];
  lang: Language;
  search: string;
  severityFilter: string;
  onSearchChange: (s: string) => void;
  onSeverityChange: (s: string) => void;
  onOpen: (r: AnalysisReport) => void;
  onDelete: (id: string) => void;
}> = ({ items, lang, search, severityFilter, onSearchChange, onSeverityChange, onOpen, onDelete }) => (
  <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-4">
    <div className="flex flex-col sm:flex-row gap-3">
      <input
        type="text"
        value={search}
        onChange={(e) => onSearchChange(e.target.value)}
        placeholder={lang === "fr" ? "Rechercher dans l'historique..." : "Search history..."}
        className="flex-1 rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm"
      />
      <select
        value={severityFilter}
        onChange={(e) => onSeverityChange(e.target.value)}
        className="rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm"
      >
        <option value="all">{lang === "fr" ? "Toutes sévérités" : "All severities"}</option>
        <option value="low">Low</option>
        <option value="guarded">Guarded</option>
        <option value="moderate">Moderate</option>
        <option value="high">High</option>
        <option value="critical">Critical</option>
      </select>
    </div>

    {items.length === 0 ? (
      <p className="text-sm text-slate-400">{lang === "fr" ? "Aucun enregistrement trouvé." : "No matching records."}</p>
    ) : (
      <div className="space-y-2">
        {items.map((r) => (
          <div key={r.id} className="flex items-center justify-between gap-3 rounded-lg border border-borderSubtle bg-surfaceAlt px-4 py-3">
            <button onClick={() => onOpen(r)} className="text-left flex-1 min-w-0">
              <div className="text-sm font-medium text-slate-100 truncate">
                {r.submission.submittedUrl || r.submission.textContent.slice(0, 90)}
              </div>
              <div className="text-xs text-slate-400">
                {new Date(r.createdAt).toLocaleString()} • {r.risk.severity.toUpperCase()} ({r.risk.riskScore}/100)
                {r.submission.isDemoData ? " • DEMO DATA" : ""}
              </div>
            </button>
            <button
              onClick={() => onDelete(r.id)}
              aria-label="Delete"
              className="p-2 rounded hover:bg-rose-950/50 text-slate-400 hover:text-rose-400"
            >
              <Trash2 className="w-4 h-4" />
            </button>
          </div>
        ))}
      </div>
    )}
  </div>
);