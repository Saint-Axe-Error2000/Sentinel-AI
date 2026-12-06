import { CorrelatedScenario, Language, SecurityFinding } from "../shared/types.js";

export function correlateFindings(findings: SecurityFinding[], lang: Language): CorrelatedScenario[] {
  const scenarios: CorrelatedScenario[] = [];
  const byCategory = (cat: SecurityFinding["category"]) => findings.filter((f) => f.category === cat);
  const hasKey = (key: string) => findings.some((f) => f.dedupKey.includes(key));

  const social = byCategory("social_engineering");
  const urls = byCategory("url_phishing");
  const impersonation = byCategory("impersonation");
  const payment = byCategory("payment_fraud");
  const files = byCategory("file_anomaly");

  // Scenario 1: Credential / Account Phishing Campaign
  if ((impersonation.length > 0 || urls.length > 0) && (hasKey("credential") || hasKey("social_urgency") || hasKey("social_intimidation"))) {
    const related = [...impersonation, ...urls, ...social];
    scenarios.push({
      scenarioId: "CORR-PHISH-01",
      title:
        lang === "fr"
          ? "Scénario corrélé d'hameçonnage ciblant les identifiants ou la marque"
          : "Correlated Brand / Credential Phishing Scenario",
      relatedFindingIds: related.map((f) => f.id),
      supportingEvidence: related.flatMap((f) => f.evidence).slice(0, 6),
      potentialAttackTechnique: "Social engineering + deceptive/lookalike link for credential or OTP capture",
      preconditions: [
        "La cible clique sur le lien et saisit ses identifiants ou codes OTP sur la page non officielle.",
      ],
      potentialImpact:
        lang === "fr"
          ? "Compromission de compte, accès frauduleux au portefeuille Mobile Money ou bancaire."
          : "Account takeover and unauthorized Mobile Money or banking access.",
      confidence: impersonation.length > 0 && urls.length > 0 ? "high" : "medium",
      plausibilityStatus: impersonation.length > 0 && urls.length > 0 ? "strong_multi_signal_pattern" : "plausible_hypothesis",
      unresolvedQuestions: [
        "La page de destination n'a pas été visitée automatiquement (politique anti-SSRF/sécurité).",
        "Vérifiez auprès du canal officiel de l'organisation si une campagne ou alerte est en cours.",
      ],
    });
  }

  // Scenario 2: Mobile Money / Merchant Spoofed Payment Fraud
  if (payment.length > 0 && (social.length > 0 || urls.length > 0)) {
    const related = [...payment, ...social, ...urls];
    scenarios.push({
      scenarioId: "CORR-MOMO-02",
      title:
        lang === "fr"
          ? "Scénario corrélé de fraude au paiement / avance de frais"
          : "Correlated Payment Spoofing or Advance-Fee Fraud Scenario",
      relatedFindingIds: related.map((f) => f.id),
      supportingEvidence: related.flatMap((f) => f.evidence).slice(0, 6),
      potentialAttackTechnique: "Spoofed payment confirmation or advance-fee pretexting under urgency",
      preconditions: [
        "Le marchand livre la marchandise sans consulter directement son solde USSD/application officielle, ou la victime verse des frais préalables.",
      ],
      potentialImpact:
        lang === "fr"
          ? "Perte financière directe ou perte de marchandise irréversible."
          : "Direct financial loss or irreversible loss of goods.",
      confidence: payment.length > 0 && social.length > 0 ? "high" : "medium",
      plausibilityStatus: "strong_multi_signal_pattern",
      unresolvedQuestions: [
        "Confirmer le solde réel via le menu USSD officiel ou l'application officielle avant toute action.",
      ],
    });
  }

  // Scenario 3: Weaponized / Deceptive Attachment Delivery
  if (files.length > 0 && (urls.length > 0 || social.length > 0)) {
    const related = [...files, ...urls, ...social];
    scenarios.push({
      scenarioId: "CORR-FILE-03",
      title:
        lang === "fr"
          ? "Scénario corrélé de pièce jointe suspecte ou piégée"
          : "Correlated Suspicious Attachment Delivery Scenario",
      relatedFindingIds: related.map((f) => f.id),
      supportingEvidence: related.flatMap((f) => f.evidence).slice(0, 6),
      potentialAttackTechnique: "Anomalous file type/active PDF object paired with social engineering lure",
      preconditions: ["Ouverture du fichier dans un lecteur vulnérable ou suivi des liens embarqués."],
      potentialImpact:
        lang === "fr"
          ? "Redirection vers un site malveillant ou exposition à un contenu actif non fiable."
          : "Malicious redirection or exposure to untrusted active document content.",
      confidence: "medium",
      plausibilityStatus: "plausible_hypothesis",
      unresolvedQuestions: [
        "Inspection statique uniquement : aucune analyse sandbox dynamique ou antivirus complète n'a été effectuée.",
      ],
    });
  }

  return scenarios;
}