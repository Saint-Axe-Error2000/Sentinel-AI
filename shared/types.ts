import { z } from "zod";

export type Language = "fr" | "en";

export type SubmissionType =
  | "text"
  | "url"
  | "screenshot"
  | "document"
  | "incident_report";

export type SeverityLevel = "low" | "guarded" | "moderate" | "high" | "critical";
export type ConfidenceLevel = "low" | "medium" | "high";
export type EvidenceQuality = "limited" | "moderate" | "strong";

export type EvidenceProvenance =
  | "confirmed_technical"
  | "observed_indicator"
  | "ai_hypothesis"
  | "unverified";

export type FindingCategory =
  | "social_engineering"
  | "url_phishing"
  | "impersonation"
  | "payment_fraud"
  | "file_anomaly"
  | "external_intel";

export interface EvidenceItem {
  id: string;
  provenance: EvidenceProvenance;
  sourceModule: string;
  summary: string;
  rawSnippet?: string;
}

export interface SecurityFinding {
  id: string;
  dedupKey: string;
  category: FindingCategory;
  title: string;
  description: string;
  severityWeight: number; // 1..30 contribution weight before correlation
  confidence: ConfidenceLevel;
  provenance: EvidenceProvenance;
  evidence: string[];
  module: string;
}

export interface UrlInspectionResult {
  originalUrl: string;
  normalizedUrl: string;
  valid: boolean;
  blockedReason?: string;
  hostname?: string;
  domain?: string;
  tld?: string;
  port?: string;
  isIpAddress: boolean;
  isShortener: boolean;
  hasPunycode: boolean;
  hasEmbeddedCredentials: boolean;
  subdomainDepth: number;
  suspiciousParams: string[];
  lookalikeTarget?: { brand: string; officialDomain: string; distance: number };
  externalChecks: ExternalReputationCheck[];
}

export interface ExternalReputationCheck {
  provider: "google_safe_browsing" | "virustotal";
  status: "not_configured" | "ok_clean" | "ok_flagged" | "error" | "skipped_unsafe_url";
  detail: string;
  checkedAt?: string;
}

export interface ImpersonationResult {
  claimedEntities: string[];
  status: "none_detected" | "verified_official_reference" | "potential_mismatch" | "unverified_claim";
  matchedBrand?: string;
  officialDomains?: string[];
  notes: string[];
}

export interface FileInspectionResult {
  filename: string;
  declaredMime: string;
  detectedMime: string;
  sizeBytes: number;
  extensionMismatch: boolean;
  suspiciousFilename: boolean;
  extractedUrls: string[];
  extractedTextPreview?: string;
  metadataAnomalies: string[];
  disclaimer: string;
}

export interface CorrelatedScenario {
  scenarioId: string;
  title: string;
  relatedFindingIds: string[];
  supportingEvidence: string[];
  potentialAttackTechnique: string;
  preconditions: string[];
  potentialImpact: string;
  confidence: ConfidenceLevel;
  plausibilityStatus: "plausible_hypothesis" | "strong_multi_signal_pattern";
  unresolvedQuestions: string[];
}

export interface ScoreFactor {
  label: string;
  points: number;
  category: FindingCategory | "correlation";
}

export interface RiskAssessment {
  riskScore: number; // 0..100
  severity: SeverityLevel;
  confidence: ConfidenceLevel;
  evidenceQuality: EvidenceQuality;
  findingsCount: number;
  mainRiskFactors: ScoreFactor[];
  classification: string;
  scoringFormulaNotes: string;
}

export const AiInterpretationSchema = z.object({
  summary: z.string().min(1),
  threatClassification: z.string().min(1),
  whyIndicatorsMatter: z.array(z.string()).min(1),
  potentialConsequences: z.array(z.string()).min(1),
  recommendedActions: z.array(z.string()).min(1),
  verificationSteps: z.array(z.string()).min(1),
  uncertaintiesAndMissingEvidence: z.array(z.string()).min(1),
  disagreementWithDeterministicScore: z.string().nullable(),
});

export type AiInterpretation = z.infer<typeof AiInterpretationSchema>;

export interface AiAdvisorState {
  available: boolean;
  provider: "gemini" | "none";
  model?: string;
  statusMessage: string;
  interpretation?: AiInterpretation;
}

export interface NormalizedSubmission {
  submissionType: SubmissionType;
  language: Language;
  textContent: string;
  submittedUrl?: string;
  extractedUrls: string[];
  extractedPhones: string[];
  extractedAmounts: string[];
  isDemoData: boolean;
  demoScenarioId?: string;
}

export interface AnalysisReport {
  id: string;
  createdAt: string;
  submission: NormalizedSubmission;
  urlInspections: UrlInspectionResult[];
  impersonation: ImpersonationResult;
  fileInspection?: FileInspectionResult;
  findings: SecurityFinding[];
  evidenceItems: EvidenceItem[];
  correlatedScenarios: CorrelatedScenario[];
  risk: RiskAssessment;
  aiAdvisor: AiAdvisorState;
  uncertainties: string[];
  recommendedActions: string[];
}

export const AnalyzeInputSchema = z.object({
  submissionType: z.enum(["text", "url", "screenshot", "document", "incident_report"]),
  language: z.enum(["fr", "en"]).default("fr"),
  text: z.string().max(25000).optional().default(""),
  url: z.string().max(2048).optional().default(""),
  incidentContext: z
    .object({
      channel: z.string().max(100).optional(),
      claimedSender: z.string().max(200).optional(),
      requestedAction: z.string().max(300).optional(),
      amountRequested: z.string().max(100).optional(),
    })
    .optional(),
  isDemoData: z.boolean().optional().default(false),
  demoScenarioId: z.string().max(64).optional(),
});

export type AnalyzeInput = z.infer<typeof AnalyzeInputSchema>;

export const FollowUpRequestSchema = z.object({
  analysisId: z.string().min(1).max(128),
  question: z.string().min(2).max(1500),
  language: z.enum(["fr", "en"]).default("fr"),
});