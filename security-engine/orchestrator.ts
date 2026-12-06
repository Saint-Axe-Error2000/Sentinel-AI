import crypto from "node:crypto";
import {
  AnalysisReport,
  AnalyzeInput,
  EvidenceItem,
  FileInspectionResult,
  SecurityFinding,
} from "../shared/types.js";
import { normalizeSubmission } from "./normalization.js";
import { analyzeMessageContent } from "./messageEngine.js";
import { analyzeUrls } from "./urlEngine.js";
import { analyzeImpersonation } from "./impersonationEngine.js";
import { inspectUploadedFile } from "./fileEngine.js";
import { correlateFindings } from "./correlationEngine.js";
import { assessRisk } from "./riskEngine.js";
import { interpretWithGemini } from "../ai/geminiAdvisor.js";

export interface UploadedFilePayload {
  originalname: string;
  mimetype: string;
  buffer: Buffer;
  size: number;
}

export class SentinelOrchestrator {
  async runAnalysis(
    input: AnalyzeInput,
    uploadedFile?: UploadedFilePayload,
    options: { skipAi?: boolean; allowExternalReputation?: boolean } = {}
  ): Promise<AnalysisReport> {
    const lang = input.language ?? "fr";
    let fileInspection: FileInspectionResult | undefined;
    let fileFindings: SecurityFinding[] = [];
    let fileExtractedText = "";

    // Step 1 & 2 (File Intake if present)
    if (uploadedFile) {
      const fileResult = inspectUploadedFile(uploadedFile, lang);
      fileInspection = fileResult.inspection;
      fileFindings = fileResult.findings;
      fileExtractedText = fileResult.extractedText;
    }

    // Step 2 & 3: Normalization & Extraction
    const combinedExtra = [
      fileExtractedText,
      ...(fileInspection?.extractedUrls ?? []),
    ]
      .filter(Boolean)
      .join("\n");

    const submission = normalizeSubmission(input, combinedExtra);

    // Step 4: Specialized Analysis Modules
    const msgFindings = analyzeMessageContent(submission.textContent, lang);
    const { inspections: urlInspections, findings: urlFindings } = await analyzeUrls(
      submission.extractedUrls,
      lang,
      { allowExternalReputation: options.allowExternalReputation }
    );
    const { result: impersonation, findings: impFindings } = analyzeImpersonation(
      submission.textContent,
      urlInspections,
      lang
    );

    const allRawFindings = [...msgFindings, ...urlFindings, ...impFindings, ...fileFindings];

    // Step 5: Correlation
    const correlatedScenarios = correlateFindings(allRawFindings, lang);

    // Step 6: Risk Assessment
    const { findings, risk } = assessRisk(allRawFindings, correlatedScenarios, lang);

    const evidenceItems: EvidenceItem[] = findings.flatMap((f) =>
      f.evidence.map((ev, idx) => ({
        id: `${f.id}_ev_${idx + 1}`,
        provenance: f.provenance,
        sourceModule: f.module,
        summary: ev,
      }))
    );

    const uncertainties: string[] = [];
    if (impersonation.status === "unverified_claim") {
      uncertainties.push(...impersonation.notes);
    }
    if (submission.extractedUrls.length > 0) {
      const notConfiguredProviders = new Set<string>();
      for (const u of urlInspections) {
        for (const ext of u.externalChecks) {
          if (ext.status === "not_configured") notConfiguredProviders.add(ext.provider);
        }
      }
      if (notConfiguredProviders.size > 0) {
        uncertainties.push(
          lang === "fr"
            ? `Vérification de réputation externe non configurée (${Array.from(notConfiguredProviders).join(", ")}) ; aucune requête live effectuée pour ces fournisseurs.`
            : `External reputation provider(s) not configured (${Array.from(notConfiguredProviders).join(", ")}); no live lookup was performed.`
        );
      }
      uncertainties.push(
        lang === "fr"
          ? "Par sécurité (protection anti-SSRF), SENTINEL ne visite pas automatiquement le contenu des pages web soumises."
          : "For security (SSRF protection), SENTINEL does not automatically crawl user-submitted web pages."
      );
    }
    if (fileInspection) {
      uncertainties.push(fileInspection.disclaimer);
    }
    if (input.submissionType === "screenshot" && !submission.textContent) {
      uncertainties.push(
        lang === "fr"
          ? "Capture d'écran reçue sans texte OCR associé : l'analyse s'appuie principalement sur l'intégrité du fichier et le contexte fourni."
          : "Screenshot received without accompanying OCR text: assessment relies primarily on file integrity and provided context."
      );
    }

    const baseActions =
      risk.riskScore >= 40
        ? lang === "fr"
          ? [
              "Ne cliquez sur aucun lien suspect et ne saisissez jamais votre code PIN, mot de passe ou OTP.",
              "Vérifiez directement via l'application officielle ou le code USSD officiel de l'organisme concerné.",
              "En cas de transaction marchande, confirmez le solde réel avant de remettre tout bien.",
            ]
          : [
              "Do not click suspicious links and never share your PIN, password, or OTP.",
              "Verify independently through the organization's official app, website, or official USSD menu.",
              "For merchant payments, confirm your actual balance before releasing goods.",
            ]
        : lang === "fr"
        ? [
            "Aucun indicateur combiné de menace critique détecté, mais conservez les vérifications d'usage avant tout paiement.",
          ]
        : [
            "No combined critical threat indicators detected, though standard verification before payments remains advised.",
          ];

    // Step 7: AI Interpretation (Gemini) with safe deterministic fallback
    const draftReport: AnalysisReport = {
      id: crypto.randomUUID(),
      createdAt: new Date().toISOString(),
      submission,
      urlInspections,
      impersonation,
      fileInspection,
      findings,
      evidenceItems,
      correlatedScenarios,
      risk,
      aiAdvisor: {
        available: false,
        provider: "none",
        statusMessage: "Pending",
      },
      uncertainties,
      recommendedActions: baseActions,
    };

    if (options.skipAi) {
      draftReport.aiAdvisor = {
        available: false,
        provider: "none",
        statusMessage:
          lang === "fr"
            ? "Interprétation IA désactivée pour cette exécution."
            : "AI interpretation skipped for this run.",
      };
      return draftReport;
    }

    const aiAdvisor = await interpretWithGemini(draftReport);
    draftReport.aiAdvisor = aiAdvisor;

    if (aiAdvisor.available && aiAdvisor.interpretation) {
      draftReport.recommendedActions = Array.from(
        new Set([...baseActions, ...aiAdvisor.interpretation.recommendedActions])
      );
      draftReport.uncertainties = Array.from(
        new Set([...uncertainties, ...aiAdvisor.interpretation.uncertaintiesAndMissingEvidence])
      );
    }

    return draftReport;
  }
}