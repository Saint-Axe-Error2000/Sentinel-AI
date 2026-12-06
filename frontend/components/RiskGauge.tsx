import React from "react";
import type { ConfidenceLevel, EvidenceQuality, SeverityLevel } from "@shared/types";

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  low: "text-emerald-400 border-emerald-500/40 bg-emerald-950/40",
  guarded: "text-sky-400 border-sky-500/40 bg-sky-950/40",
  moderate: "text-amber-400 border-amber-500/40 bg-amber-950/40",
  high: "text-orange-400 border-orange-500/40 bg-orange-950/40",
  critical: "text-rose-400 border-rose-500/40 bg-rose-950/40",
};

export const RiskGauge: React.FC<{
  score: number;
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  evidenceQuality: EvidenceQuality;
  findingsCount: number;
  lang: "fr" | "en";
}> = ({ score, severity, confidence, evidenceQuality, findingsCount, lang }) => {
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  const strokeColor =
    score >= 80
      ? "#f43f5e"
      : score >= 60
      ? "#fb923c"
      : score >= 40
      ? "#fbbf24"
      : score >= 20
      ? "#38bdf8"
      : "#34d399";

  return (
    <div className="rounded-xl border border-borderSubtle bg-surface p-5 flex flex-col sm:flex-row items-center gap-6">
      <div className="relative w-36 h-36 flex items-center justify-center shrink-0">
        <svg className="w-36 h-36 -rotate-90" viewBox="0 0 128 128">
          <circle cx="64" cy="64" r={radius} stroke="#1E2E4F" strokeWidth="10" fill="none" />
          <circle
            cx="64"
            cy="64"
            r={radius}
            stroke={strokeColor}
            strokeWidth="10"
            strokeLinecap="round"
            fill="none"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
          />
        </svg>
        <div className="absolute text-center">
          <div className="text-3xl font-bold text-slate-100">{score}</div>
          <div className="text-xs uppercase tracking-wider text-slate-400">/ 100</div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 w-full text-sm">
        <div className="rounded-lg bg-surfaceAlt p-3 border border-borderSubtle">
          <div className="text-xs text-slate-400">{lang === "fr" ? "Sévérité" : "Severity"}</div>
          <span className={`inline-block mt-1 px-2 py-0.5 rounded border text-xs font-semibold uppercase ${SEVERITY_COLORS[severity]}`}>
            {severity}
          </span>
        </div>
        <div className="rounded-lg bg-surfaceAlt p-3 border border-borderSubtle">
          <div className="text-xs text-slate-400">{lang === "fr" ? "Confiance" : "Confidence"}</div>
          <div className="mt-1 font-semibold uppercase text-cyan-300">{confidence}</div>
        </div>
        <div className="rounded-lg bg-surfaceAlt p-3 border border-borderSubtle">
          <div className="text-xs text-slate-400">{lang === "fr" ? "Qualité preuves" : "Evidence Quality"}</div>
          <div className="mt-1 font-semibold uppercase text-slate-200">{evidenceQuality}</div>
        </div>
        <div className="rounded-lg bg-surfaceAlt p-3 border border-borderSubtle">
          <div className="text-xs text-slate-400">{lang === "fr" ? "Indicateurs" : "Findings"}</div>
          <div className="mt-1 font-semibold text-slate-200">{findingsCount}</div>
        </div>
      </div>
    </div>
  );
};