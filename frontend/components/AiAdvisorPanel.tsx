import React, { useState } from "react";
import { Bot, Send } from "lucide-react";
import type { AnalysisReport, Language } from "@shared/types";
import { askAdvisorApi } from "../api";

export const AiAdvisorPanel: React.FC<{ report: AnalysisReport; lang: Language }> = ({ report, lang }) => {
  const [question, setQuestion] = useState("");
  const [messages, setMessages] = useState<Array<{ role: "user" | "assistant"; text: string }>>([]);
  const [loading, setLoading] = useState(false);

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!question.trim() || loading) return;
    const q = question.trim();
    setQuestion("");
    setMessages((prev) => [...prev, { role: "user", text: q }]);
    setLoading(true);
    try {
      const resp = await askAdvisorApi(report.id, q, lang);
      setMessages((prev) => [...prev, { role: "assistant", text: resp.answer }]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        { role: "assistant", text: err instanceof Error ? err.message : "Advisor error" },
      ]);
    } finally {
      setLoading(false);
    }
  };

  const interp = report.aiAdvisor.interpretation;

  return (
    <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-cyan-300 flex items-center gap-2">
          <Bot className="w-4 h-4" />
          {lang === "fr" ? "Conseiller IA Sécurité (Gemini)" : "AI Security Advisor (Gemini)"}
        </h3>
        <span className="text-xs font-mono text-slate-400">
          {report.aiAdvisor.available ? report.aiAdvisor.model : "Offline / Fallback"}
        </span>
      </div>

      {!report.aiAdvisor.available || !interp ? (
        <div className="rounded-lg border border-amber-500/30 bg-amber-950/20 p-3 text-xs text-amber-200">
          {report.aiAdvisor.statusMessage}
        </div>
      ) : (
        <div className="space-y-3 text-sm text-slate-200 bg-surfaceAlt p-4 rounded-lg border border-borderSubtle">
          <p className="font-medium text-slate-100">{interp.summary}</p>
          {interp.disagreementWithDeterministicScore && (
            <div className="text-xs text-amber-300 border-l-2 border-amber-400 pl-3">
              Note IA: {interp.disagreementWithDeterministicScore}
            </div>
          )}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs text-slate-300">
            <div>
              <div className="font-semibold text-cyan-300 mb-1">
                {lang === "fr" ? "Pourquoi ces indices comptent" : "Why Indicators Matter"}
              </div>
              <ul className="list-disc pl-4 space-y-1">
                {interp.whyIndicatorsMatter.map((x, i) => (
                  <li key={i}>{x}</li>
                ))}
              </ul>
            </div>
            <div>
              <div className="font-semibold text-cyan-300 mb-1">
                {lang === "fr" ? "Comment vérifier sans risque" : "Safe Verification Steps"}
              </div>
              <ul className="list-disc pl-4 space-y-1">
                {interp.verificationSteps.map((x, i) => (
                  <li key={i}>{x}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      <div className="space-y-2 max-h-60 overflow-y-auto">
        {messages.map((m, idx) => (
          <div
            key={idx}
            className={`text-xs p-3 rounded-lg ${
              m.role === "user"
                ? "bg-cyan-500/15 text-cyan-100 ml-8 border border-cyan-500/30"
                : "bg-surfaceAlt text-slate-200 mr-8 border border-borderSubtle"
            }`}
          >
            {m.text}
          </div>
        ))}
      </div>

      <form onSubmit={handleAsk} className="flex gap-2">
        <input
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder={
            lang === "fr"
              ? "Posez une question sur ce rapport (ex: comment vérifier l'expéditeur ?)..."
              : "Ask a follow-up question about this assessment..."
          }
          className="flex-1 rounded-lg bg-midnight border border-borderSubtle px-3 py-2 text-sm focus:outline-none focus:border-cyan-400"
        />
        <button
          type="submit"
          disabled={loading}
          className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-midnight font-semibold text-sm flex items-center gap-1.5"
        >
          <Send className="w-3.5 h-3.5" />
          {lang === "fr" ? "Envoyer" : "Send"}
        </button>
      </form>
    </div>
  );
};