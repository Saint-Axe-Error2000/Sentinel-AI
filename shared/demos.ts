import { AnalyzeInput } from "./types.js";

export interface DemoScenario {
  id: string;
  code: string;
  titleFr: string;
  titleEn: string;
  badge: "DEMO DATA";
  expectedRiskBand: string;
  expectedSummaryFr: string;
  expectedSummaryEn: string;
  payload: AnalyzeInput;
}

export const DEMO_SCENARIOS: DemoScenario[] = [
  {
    id: "demo-a-fake-momo",
    code: "SCENARIO A",
    titleFr: "Faux paiement Mobile Money (Marchand)",
    titleEn: "Fake Mobile Money Payment Confirmation",
    badge: "DEMO DATA",
    expectedRiskBand: "High / Critical",
    expectedSummaryFr:
      "Détecte usurpation potentielle d'alerte de transfert, urgence artificielle demandant la livraison immédiate et lien suspect.",
    expectedSummaryEn:
      "Detects potential transfer alert spoofing, artificial urgency demanding immediate goods release, and suspicious link.",
    payload: {
      submissionType: "text",
      url: "",
      language: "fr",
      isDemoData: true,
      demoScenarioId: "demo-a-fake-momo",
      text:
        "[SYNTHETIC DEMO] OrangeMoney-Alert: Vous avez recu 145.000 FCFA de client #237690000000. " +
        "Transaction en attente de validation marchande. URGENT: remettez le colis au livreur maintenant et " +
        "confirmez votre code PIN sur http://orange-cm-verify-pay.xyz/confirm?tx=88412 sinon le montant sera annule sous 10 minutes.",
    },
  },
  {
    id: "demo-b-reward-phish",
    code: "SCENARIO B",
    titleFr: "Hameçonnage par fausse récompense",
    titleEn: "Phishing Reward Lure",
    badge: "DEMO DATA",
    expectedRiskBand: "High / Critical",
    expectedSummaryFr:
      "Corrèle promesse de gain irréaliste, urgence et domaine sosie d'un opérateur régional.",
    expectedSummaryEn:
      "Correlates unrealistic reward lure, urgency, and lookalike domain targeting a regional operator.",
    payload: {
      submissionType: "text",
      url: "",
      language: "fr",
      isDemoData: true,
      demoScenarioId: "demo-b-reward-phish",
      text:
        "[SYNTHETIC DEMO] Felicitation ! MTN MoMo Promo 2026: Votre numero a gagne 500 000 FCFA. " +
        "Reclamez votre prime avant ce soir en entrant votre mot de passe et OTP ici: https://mtn-momo-promo-bonus.top/claim",
    },
  },
  {
    id: "demo-c-fake-job",
    code: "SCENARIO C",
    titleFr: "Fausse offre d'emploi avec frais de dossier",
    titleEn: "Fake Recruitment Offer Requesting Upfront Fee",
    badge: "DEMO DATA",
    expectedRiskBand: "Moderate / High",
    expectedSummaryFr:
      "Identifie recrutement atypique avec promesse salariale élevée et demande d'avance financière.",
    expectedSummaryEn:
      "Identifies atypical recruitment promise paired with upfront application fee demand.",
    payload: {
      submissionType: "incident_report",
      url: "",
      language: "fr",
      isDemoData: true,
      demoScenarioId: "demo-c-fake-job",
      text:
        "[SYNTHETIC DEMO] Recrutement urgent ONG Internationale a Douala & Yaounde. Salaire garanti 650.000 FCFA/mois sans entretien. " +
        "Pour finaliser votre dossier, envoyez 25.000 FCFA de frais de traitement par Mobile Money au responsable RH avant 17h.",
      incidentContext: {
        channel: "WhatsApp",
        claimedSender: "Direction RH Programme International",
        requestedAction: "Paiement frais de dossier",
        amountRequested: "25 000 FCFA",
      },
    },
  },
  {
    id: "demo-d-brand-impersonation",
    code: "SCENARIO D",
    titleFr: "Usurpation de marque bancaire",
    titleEn: "Bank Brand Impersonation",
    badge: "DEMO DATA",
    expectedRiskBand: "High / Critical",
    expectedSummaryFr:
      "Met en évidence une menace de suspension de compte et un domaine non officiel imitant une banque.",
    expectedSummaryEn:
      "Highlights account suspension intimidation and unofficial domain imitating a commercial bank.",
    payload: {
      submissionType: "url",
      language: "fr",
      isDemoData: true,
      demoScenarioId: "demo-d-brand-impersonation",
      url: "https://afriland-firstbank-security-update.com/login?session=expired",
      text:
        "[SYNTHETIC DEMO] Alerte securite Afriland First Bank: votre compte sera bloque definitivement sous 24h. Verifiez vos identifiants sur le lien ci-joint.",
    },
  },
  {
    id: "demo-e-benign",
    code: "SCENARIO E",
    titleFr: "Message légitime (Mobile Money / Cameroun)",
    titleEn: "Benign Legitimate Message (Mobile Money / Cameroon)",
    badge: "DEMO DATA",
    expectedRiskBand: "Low",
    expectedSummaryFr:
      "Ne classe pas le message comme frauduleux malgré la mention de Mobile Money et du Cameroun.",
    expectedSummaryEn:
      "Does not flag as malicious merely for mentioning Mobile Money and Cameroon.",
    payload: {
      submissionType: "text",
      url: "",
      language: "fr",
      isDemoData: true,
      demoScenarioId: "demo-e-benign",
      text:
        "[SYNTHETIC DEMO] Bonjour Marc, j'ai bien note la facture pour la livraison a Yaounde. " +
        "Je passerai a la boutique demain matin vers 10h pour regler par Mobile Money ou en especes apres verification du materiel. Bonne soiree.",
    },
  },
];
