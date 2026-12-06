import React from "react";
import type { Language } from "@shared/types";
import type { IntegrationStatus } from "../api";

export const SettingsView: React.FC<{
  lang: Language;
  onLangChange: (l: Language) => void;
  integrations: IntegrationStatus | null;
}> = ({ lang, onLangChange, integrations }) => (
  <div className="rounded-xl border border-borderSubtle bg-surface p-5 space-y-5 text-sm">
    <div>
      <label className="block text-xs uppercase text-slate-400 mb-2">
        {lang === "fr" ? "Langue de l'interface & des rapports" : "Interface & Report Language"}
      </label>
      <div className="flex gap-2">
        <button
          onClick={() => onLangChange("fr")}
          className={`px-4 py-2 rounded-lg border ${lang === "fr" ? "border-cyan-400 bg-cyan-500/15 text-cyan-300" : "border-borderSubtle bg-surfaceAlt"}`}
        >
          Français (Défaut)
        </button>
        <button
          onClick={() => onLangChange("en")}
          className={`px-4 py-2 rounded-lg border ${lang === "en" ? "border-cyan-400 bg-cyan-500/15 text-cyan-300" : "border-borderSubtle bg-surfaceAlt"}`}
        >
          English
        </button>
      </div>
    </div>

    <div>
      <h4 className="text-xs uppercase text-slate-400 mb-2">
        {lang === "fr" ? "Statut des intégrations serveur" : "Server Integration Status"}
      </h4>
      {integrations ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div className="rounded-lg bg-surfaceAlt border border-borderSubtle p-3">
            Gemini API: {integrations.gemini.configured ? `Configured (${integrations.gemini.model})` : "Not configured"}
          </div>
          <div className="rounded-lg bg-surfaceAlt border border-borderSubtle p-3">
            Google Safe Browsing: {integrations.googleSafeBrowsing.configured ? "Configured" : "Not configured"}
          </div>
          <div className="rounded-lg bg-surfaceAlt border border-borderSubtle p-3">
            VirusTotal: {integrations.virusTotal.configured ? "Configured" : "Not configured"}
          </div>
          <div className="rounded-lg bg-surfaceAlt border border-borderSubtle p-3">
            Persistence: {integrations.persistence.mode}
          </div>
        </div>
      ) : (
        <div className="text-xs text-slate-400">Loading...</div>
      )}
    </div>

    <div className="rounded-lg bg-midnight border border-borderSubtle p-4 text-xs text-slate-300 space-y-1">
      <div className="font-semibold text-cyan-300">{lang === "fr" ? "Confidentialité & Sécurité" : "Data & Security Notice"}</div>
      <p>
        {lang === "fr"
          ? "Aucune clé API n'est exposée au navigateur. Les URL soumises ne sont jamais visitées automatiquement (anti-SSRF) et les fichiers uploadés ne sont jamais exécutés."
          : "No API keys are exposed in frontend code. Submitted URLs are never crawled automatically (SSRF guard) and uploaded files are never executed."}
      </p>
    </div>
  </div>
);