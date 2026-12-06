import {
  ConfidenceLevel,
  CorrelatedScenario,
  EvidenceQuality,
  Language,
  RiskAssessment,
  ScoreFactor,
  SecurityFinding,
  SeverityLevel,
} from "../shared/types.js";

function severityFromScore(score: number): SeverityLevel {
  if (score <= 19) return "low";
  if (score <= 39) return "guarded";
  if (score <= 59) return "moderate";
  if (score <= 79) return "high";
  return "critical";
}

function classificationFromSeverity(severity: SeverityLevel, lang: Language): string {
  const mapFr: Record<SeverityLevel, string> = {
    low: "Risque faible — aucun indicateur combiné de fraude détecté",
    guarded: "Vigilance — signaux isolés à vérifier",
    moderate: "Suspect — plusieurs indices d'ingénierie sociale ou techniques",
    high: "Haut risque — forte probabilité de fraude ou d'hameçonnage",
    critical: "Risque critique — convergence d'indicateurs de menace élevée",
  };
  const mapEn: Record<SeverityLevel, string> = {
    low: "Low Risk — no combined fraud indicators detected",
    guarded: "Guarded — isolated indicators require verification",
    moderate: "Moderate Risk — multiple social engineering or technical indicators",
    high: "High Risk — strong indicators of phishing or fraud",
    critical: "Critical Risk — high-confidence convergence of threat signals",
  };
  return lang === "fr" ? mapFr[severity] : mapEn[severity];
}

export function assessRisk(
  rawFindings: SecurityFinding[],
  correlatedScenarios: CorrelatedScenario[],
  lang: Language
): { findings: SecurityFinding[]; risk: RiskAssessment } {
  // Deduplicate by dedupKey so the same signal is never counted twice
  const dedupMap = new Map<string, SecurityFinding>();
  for (const f of rawFindings) {
    const existing = dedupMap.get(f.dedupKey);
    if (!existing || f.severityWeight > existing.severityWeight) {
      dedupMap.set(f.dedupKey, f);
    }
  }
  const findings = Array.from(dedupMap.values());

  const mainRiskFactors: ScoreFactor[] = findings.map((f) => ({
    label: f.title,
    points: f.severityWeight,
    category: f.category,
  }));

  let totalScore = findings.reduce((acc, f) => acc + f.severityWeight, 0);

  // Correlation bonus: independent multi-category convergence increases risk
  if (correlatedScenarios.length > 0) {
    const bonus = Math.min(20, correlatedScenarios.length * 10);
    totalScore += bonus;
    mainRiskFactors.push({
      label:
        lang === "fr"
          ? `Corrélation multi-signaux (${correlatedScenarios.length} scénario(s))`
          : `Multi-signal correlation (${correlatedScenarios.length} scenario(s))`,
      points: bonus,
      category: "correlation",
    });
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(totalScore)));
  const severity = severityFromScore(riskScore);

  // Separate Confidence & Evidence Quality from Risk Score
  const technicalCount = findings.filter((f) => f.provenance === "confirmed_technical").length;
  const highConfCount = findings.filter((f) => f.confidence === "high").length;

  let evidenceQuality: EvidenceQuality = "limited";
  if (technicalCount >= 2 || (technicalCount >= 1 && findings.length >= 3)) {
    evidenceQuality = "strong";
  } else if (findings.length >= 2 || technicalCount === 1) {
    evidenceQuality = "moderate";
  }

  let confidence: ConfidenceLevel = "low";
  if (findings.length === 0) {
    confidence = "medium"; // Benign absence of indicators is a moderate-confidence observation, not certainty
  } else if (highConfCount >= 2 && technicalCount >= 1) {
    confidence = "high";
  } else if (findings.length >= 2 || highConfCount >= 1) {
    confidence = "medium";
  }

  return {
    findings,
    risk: {
      riskScore,
      severity,
      confidence,
      evidenceQuality,
      findingsCount: findings.length,
      mainRiskFactors: mainRiskFactors.sort((a, b) => b.points - a.points),
      classification: classificationFromSeverity(severity, lang),
      scoringFormulaNotes:
        "Deterministic additive deduplicated indicator weights (capped at 100) + multi-signal correlation bonus. Confidence measures evidence strength independently from severity.",
    },
  };
}