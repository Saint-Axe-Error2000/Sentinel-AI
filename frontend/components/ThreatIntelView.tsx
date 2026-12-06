import React from "react";
import type { AnalysisReport, Language } from "@shared/types";

export const ThreatIntelView: React.FC<{ history: AnalysisReport[]; lang: Language }> = ({ history, lang }) => {
  const urlChecks = history.flatMap((r) =>
    r.urlInspections.map((u) => ({ reportId: r.id, isDemo: r.submission.isDemoData, inspection: u }))
  );

  return (
    <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-4">
      <h3 className="text-sm font-semibold uppercase tracking-wider text-cyan-300">
        {lang === "fr" ? "Indicateurs URL & Provenance Threat Intel" : "URL Indicators & Threat Intel Provenance"}
      </h3>
      <p className="text-xs text-slate-400">
        {lang === "fr"
          ? "Distingue clairement les indicateurs structurels locaux des vérifications externes (Google Safe Browsing / VirusTotal)."
          : "Clearly separates local structural indicators from optional external reputation lookups."}
      </p>
      {urlChecks.length === 0 ? (
        <p className="text-sm text-slate-400">{lang === "fr" ? "Aucune URL analysée pour le moment." : "No URLs analyzed yet."}</p>
      ) : (
        <div className="space-y-3">
          {urlChecks.slice(0, 20).map((entry, idx) => (
            <div key={idx} className="rounded-lg border border-borderSubtle bg-surfaceAlt p-3 text-xs space-y-1">
              <div className="flex items-center justify-between">
                <span className="font-mono text-slate-100 break-all">{entry.inspection.normalizedUrl}</span>
                {entry.isDemo && <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300">DEMO DATA</span>}
              </div>
              <div className="text-slate-400">
                Local lookalike: {entry.inspection.lookalikeTarget ? entry.inspection.lookalikeTarget.brand : "None"} •
                IP URL: {String(entry.inspection.isIpAddress)} • Punycode: {String(entry.inspection.hasPunycode)}
              </div>
              <div className="flex flex-wrap gap-2 pt-1">
                {entry.inspection.externalChecks.map((ext, i) => (
                  <span key={i} className="px-2 py-0.5 rounded bg-midnight border border-borderSubtle text-slate-300">
                    {ext.provider}: {ext.status}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};