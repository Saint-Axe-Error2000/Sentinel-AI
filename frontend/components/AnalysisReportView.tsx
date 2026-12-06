import React from "react";
import { CheckCircle2, HelpCircle, Link2, ShieldAlert } from "lucide-react";
import type { AnalysisReport, EvidenceProvenance, Language } from "@shared/types";
import { RiskGauge } from "./RiskGauge";

const PROVENANCE_LABELS: Record<EvidenceProvenance, { fr: string; en: string; cls: string }> = {
  confirmed_technical: {
    fr: "Preuve technique confirmée",
    en: "Confirmed Technical",
    cls: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
  },
  observed_indicator: {
    fr: "Indicateur observé",
    en: "Observed Indicator",
    cls: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  },
  ai_hypothesis: {
    fr: "Hypothèse IA",
    en: "AI Hypothesis",
    cls: "bg-indigo-500/15 text-indigo-300 border-indigo-500/40",
  },
  unverified: {
    fr: "Non vérifié",
    en: "Unverified",
    cls: "bg-slate-700/40 text-slate-300 border-slate-600",
  },
};

export const AnalysisReportView: React.FC<{ report: AnalysisReport; lang: Language }> = ({
  report,
  lang,
}) => {
  return (
    <div className="space-y-5">
      {report.submission.isDemoData && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-950/30 px-4 py-2 text-xs font-semibold text-amber-300 tracking-wide">
          DEMO DATA — {report.submission.demoScenarioId} (Synthetic demonstration case, not live global telemetry)
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <RiskGauge
          score={report.risk.riskScore}
          severity={report.risk.severity}
          confidence={report.risk.confidence}
          evidenceQuality={report.risk.evidenceQuality}
          findingsCount={report.risk.findingsCount}
          lang={lang}
        />

        <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-3">
          <div className="text-xs uppercase tracking-wider text-slate-400">
            {lang === "fr" ? "Classification & Facteurs de Score" : "Classification & Score Breakdown"}
          </div>
          <div className="text-base font-semibold text-slate-100">{report.risk.classification}</div>
          <div className="space-y-1.5">
            {report.risk.mainRiskFactors.length === 0 ? (
              <div className="text-sm text-emerald-400">
                {lang === "fr" ? "Aucun facteur de risque détecté." : "No risk factors detected."}
              </div>
            ) : (
              report.risk.mainRiskFactors.map((f, idx) => (
                <div key={idx} className="flex items-center justify-between text-xs bg-surfaceAlt px-3 py-2 rounded border border-borderSubtle">
                  <span className="text-slate-200">{f.label}</span>
                  <span className="font-mono font-semibold text-cyan-300">+{f.points} pts</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Findings */}
      <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-3">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-cyan-300 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4" />
          {lang === "fr" ? "Indicateurs & Preuves" : "Indicators & Evidence"}
        </h3>
        {report.findings.length === 0 ? (
          <p className="text-sm text-slate-400">
            {lang === "fr"
              ? "Aucun indicateur déterministe suspect relevé dans ce contenu."
              : "No suspicious deterministic indicators observed in this submission."}
          </p>
        ) : (
          <div className="space-y-3">
            {report.findings.map((f) => {
              const prov = PROVENANCE_LABELS[f.provenance];
              return (
                <div key={f.id} className="rounded-lg border border-borderSubtle bg-surfaceAlt p-4 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="font-medium text-sm text-slate-100">{f.title}</div>
                    <div className="flex items-center gap-2">
                      <span className={`text-[11px] px-2 py-0.5 rounded border ${prov.cls}`}>
                        {lang === "fr" ? prov.fr : prov.en}
                      </span>
                      <span className="text-[11px] text-slate-400 font-mono">{f.module}</span>
                    </div>
                  </div>
                  <p className="text-xs text-slate-300">{f.description}</p>
                  <ul className="text-xs text-slate-400 list-disc pl-5 space-y-0.5">
                    {f.evidence.map((ev, i) => (
                      <li key={i} className="font-mono break-all">{ev}</li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Correlated Scenarios */}
      {report.correlatedScenarios.length > 0 && (
        <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-3">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-cyan-300 flex items-center gap-2">
            <Link2 className="w-4 h-4" />
            {lang === "fr" ? "Scénarios d'attaque corrélés" : "Correlated Attack Scenarios"}
          </h3>
          {report.correlatedScenarios.map((sc) => (
            <div key={sc.scenarioId} className="rounded-lg border border-borderSubtle bg-surfaceAlt p-4 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-sm text-slate-100">{sc.title}</span>
                <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono">
                  {sc.scenarioId} ({sc.confidence})
                </span>
              </div>
              <div className="text-slate-300">
                <strong>Technique:</strong> {sc.potentialAttackTechnique}
              </div>
              <div className="text-slate-300">
                <strong>{lang === "fr" ? "Impact potentiel:" : "Potential Impact:"}</strong> {sc.potentialImpact}
              </div>
              <div className="text-slate-400">
                <strong>{lang === "fr" ? "Questions non résolues:" : "Unresolved Questions:"}</strong>{" "}
                {sc.unresolvedQuestions.join(" | ")}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Actions & Uncertainties */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-2">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-emerald-400 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4" />
            {lang === "fr" ? "Actions recommandées" : "Recommended Actions"}
          </h3>
          <ul className="space-y-2 text-sm text-slate-200 list-disc pl-5">
            {report.recommendedActions.map((act, i) => (
              <li key={i}>{act}</li>
            ))}
          </ul>
        </div>

        <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-2">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-amber-300 flex items-center gap-2">
            <HelpCircle className="w-4 h-4" />
            {lang === "fr" ? "Incertitudes & Limites de vérification" : "Uncertainties & Verification Gaps"}
          </h3>
          <ul className="space-y-2 text-xs text-slate-300 list-disc pl-5">
            {report.uncertainties.length === 0 ? (
              <li>{lang === "fr" ? "Aucune lacune majeure signalée." : "No major verification gaps noted."}</li>
            ) : (
              report.uncertainties.map((u, i) => <li key={i}>{u}</li>)
            )}
          </ul>
        </div>
      </div>
    </div>
  );
};