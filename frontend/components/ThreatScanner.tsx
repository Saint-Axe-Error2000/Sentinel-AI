import React, { useState } from "react";
import { AlertTriangle, FileUp, Globe, MessageSquare, ShieldAlert, Play } from "lucide-react";
import type { AnalyzeInput, Language, SubmissionType } from "@shared/types";
import type { DemoScenario } from "@shared/demos";

interface Props {
  lang: Language;
  demos: DemoScenario[];
  loading: boolean;
  error: string | null;
  onSubmit: (input: AnalyzeInput, file?: File) => void;
}

export const ThreatScanner: React.FC<Props> = ({ lang, demos, loading, error, onSubmit }) => {
  const [submissionType, setSubmissionType] = useState<SubmissionType>("text");
  const [text, setText] = useState("");
  const [url, setUrl] = useState("");
  const [channel, setChannel] = useState("WhatsApp");
  const [claimedSender, setClaimedSender] = useState("");
  const [requestedAction, setRequestedAction] = useState("");
  const [amountRequested, setAmountRequested] = useState("");
  const [file, setFile] = useState<File | undefined>(undefined);

  const handleRun = (e: React.FormEvent) => {
    e.preventDefault();
    onSubmit(
      {
        submissionType,
        language: lang,
        text,
        url,
        incidentContext:
          submissionType === "incident_report"
            ? { channel, claimedSender, requestedAction, amountRequested }
            : undefined,
        isDemoData: false,
      },
      file
    );
  };

  const tabs: Array<{ id: SubmissionType; labelFr: string; labelEn: string; icon: React.ReactNode }> = [
    { id: "text", labelFr: "Message / SMS", labelEn: "Text / Message", icon: <MessageSquare className="w-4 h-4" /> },
    { id: "url", labelFr: "URL / Domaine", labelEn: "URL / Domain", icon: <Globe className="w-4 h-4" /> },
    { id: "screenshot", labelFr: "Capture d'écran", labelEn: "Screenshot", icon: <FileUp className="w-4 h-4" /> },
    { id: "document", labelFr: "Document (PDF/TXT)", labelEn: "Document (PDF/TXT)", icon: <FileUp className="w-4 h-4" /> },
    { id: "incident_report", labelFr: "Rapport d'incident", labelEn: "Incident Report", icon: <ShieldAlert className="w-4 h-4" /> },
  ];

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-borderSubtle bg-surface p-5">
        <div className="flex flex-wrap gap-2 mb-5">
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubmissionType(t.id)}
              className={`flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium border transition ${
                submissionType === t.id
                  ? "bg-cyan-500/15 border-cyan-400/50 text-cyan-300"
                  : "bg-surfaceAlt border-borderSubtle text-slate-300 hover:border-slate-500"
              }`}
            >
              {t.icon}
              {lang === "fr" ? t.labelFr : t.labelEn}
            </button>
          ))}
        </div>

        <form onSubmit={handleRun} className="space-y-4">
          {(submissionType === "url" || submissionType === "text" || submissionType === "incident_report") && (
            <div>
              <label className="block text-xs uppercase tracking-wider text-slate-400 mb-1.5">
                {lang === "fr" ? "URL suspecte (optionnel pour texte)" : "Suspicious URL (optional for text)"}
              </label>
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://exemple-suspect.xyz/confirm"
                className="w-full rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
              />
            </div>
          )}

          {submissionType === "incident_report" && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <input
                type="text"
                value={channel}
                onChange={(e) => setChannel(e.target.value)}
                placeholder={lang === "fr" ? "Canal (SMS, WhatsApp, Email...)" : "Channel (SMS, WhatsApp, Email...)"}
                className="rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm"
              />
              <input
                type="text"
                value={claimedSender}
                onChange={(e) => setClaimedSender(e.target.value)}
                placeholder={lang === "fr" ? "Expéditeur prétendu" : "Claimed sender"}
                className="rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm"
              />
              <input
                type="text"
                value={requestedAction}
                onChange={(e) => setRequestedAction(e.target.value)}
                placeholder={lang === "fr" ? "Action demandée" : "Requested action"}
                className="rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm"
              />
              <input
                type="text"
                value={amountRequested}
                onChange={(e) => setAmountRequested(e.target.value)}
                placeholder={lang === "fr" ? "Montant éventuel" : "Amount if any"}
                className="rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm"
              />
            </div>
          )}

          {(submissionType === "screenshot" || submissionType === "document") && (
            <div>
              <label className="block text-xs uppercase tracking-wider text-slate-400 mb-1.5">
                {submissionType === "screenshot"
                  ? lang === "fr"
                    ? "Téléverser capture (PNG, JPG, WEBP — max 5 Mo)"
                    : "Upload screenshot (PNG, JPG, WEBP — max 5 MB)"
                  : lang === "fr"
                  ? "Téléverser document (PDF, TXT — max 5 Mo)"
                  : "Upload document (PDF, TXT — max 5 MB)"}
              </label>
              <input
                type="file"
                accept={submissionType === "screenshot" ? ".png,.jpg,.jpeg,.webp" : ".pdf,.txt"}
                onChange={(e) => setFile(e.target.files?.[0])}
                className="block w-full text-sm text-slate-300 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:bg-cyan-500/20 file:text-cyan-300 hover:file:bg-cyan-500/30"
              />
            </div>
          )}

          <div>
            <label className="block text-xs uppercase tracking-wider text-slate-400 mb-1.5">
              {lang === "fr" ? "Contenu du message ou contexte" : "Message content or context"}
            </label>
            <textarea
              rows={5}
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder={
                lang === "fr"
                  ? "Collez ici le SMS, message WhatsApp, e-mail ou description de l'incident..."
                  : "Paste suspicious SMS, WhatsApp message, email, or incident details..."
              }
              className="w-full rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
            />
          </div>

          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-sm text-rose-300">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-midnight font-semibold text-sm transition"
          >
            {loading
              ? lang === "fr"
                ? "Analyse en cours..."
                : "Analyzing..."
              : lang === "fr"
              ? "Lancer l'analyse SENTINEL"
              : "Run SENTINEL Analysis"}
          </button>
        </form>
      </div>

      <div className="rounded-xl border border-borderSubtle bg-surface p-5">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-cyan-300">
            {lang === "fr" ? "Mode Démonstration (Données Synthétiques)" : "Demonstration Mode (Synthetic DEMO DATA)"}
          </h3>
          <span className="text-xs px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
            DEMO DATA
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {demos.map((demo) => (
            <button
              key={demo.id}
              type="button"
              disabled={loading}
              onClick={() => onSubmit({ ...demo.payload, language: lang })}
              className="text-left rounded-lg border border-borderSubtle bg-surfaceAlt p-3 hover:border-cyan-400/50 transition flex flex-col justify-between gap-2"
            >
              <div>
                <div className="flex items-center justify-between text-xs text-cyan-300 font-semibold">
                  <span>{demo.code}</span>
                  <Play className="w-3.5 h-3.5" />
                </div>
                <div className="text-sm font-medium text-slate-100 mt-1">
                  {lang === "fr" ? demo.titleFr : demo.titleEn}
                </div>
                <p className="text-xs text-slate-400 mt-1">
                  {lang === "fr" ? demo.expectedSummaryFr : demo.expectedSummaryEn}
                </p>
              </div>
              <div className="text-[11px] text-slate-400">
                Expected: <span className="text-slate-200">{demo.expectedRiskBand}</span>
              </div>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};