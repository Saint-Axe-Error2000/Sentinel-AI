import { Language, SecurityFinding } from "../shared/types.js";

interface PatternRule {
  id: string;
  dedupKey: string;
  category: SecurityFinding["category"];
  titleFr: string;
  titleEn: string;
  descFr: string;
  descEn: string;
  weight: number;
  patterns: RegExp[];
  minMatches?: number;
}

const MESSAGE_RULES: PatternRule[] = [
  {
    id: "msg_urgency",
    dedupKey: "social_urgency",
    category: "social_engineering",
    titleFr: "Pression temporelle / urgence artificielle",
    titleEn: "Artificial urgency / time pressure",
    descFr: "Le texte impose un délai court pour court-circuiter la vérification calme.",
    descEn: "The message imposes a tight deadline to discourage careful verification.",
    weight: 14,
    patterns: [
      /\b(urgent|immédiatement|immediatement|maintenant|sans délai|sous \d+\s?(?:min|minutes|h|heures)|avant ce soir|expir(?:e|é|ation)|dernière chance|derniere chance)\b/i,
      /\b(immediately|right now|within \d+\s?(?:min|minutes|hours)|expires? soon|act fast)\b/i,
    ],
  },
  {
    id: "msg_intimidation",
    dedupKey: "social_intimidation",
    category: "social_engineering",
    titleFr: "Menace ou intimidation (blocage / annulation)",
    titleEn: "Threats or intimidation (account suspension / loss)",
    descFr: "Le message menace d'une suspension de compte, de poursuites ou d'annulation imminente.",
    descEn: "The message threatens account suspension, penalties, or imminent loss.",
    weight: 18,
    patterns: [
      /\b(sera bloqué|sera bloque|suspendu|fermeture définitive|annul(?:é|e) sous|poursuites|amende|sanction|désactivé|desactive)\b/i,
      /\b(account (?:will be )?(?:suspended|blocked|closed)|permanently disabled|legal action)\b/i,
    ],
  },
  {
    id: "msg_credential_harvest",
    dedupKey: "credential_request",
    category: "social_engineering",
    titleFr: "Demande de code PIN, mot de passe ou OTP",
    titleEn: "Request for PIN, password, or OTP authentication code",
    descFr: "Un service légitime ne demande jamais votre code secret, PIN ou code OTP via un lien ou message.",
    descEn: "Legitimate services never request secret PINs, passwords, or OTP codes via chat or external links.",
    weight: 28,
    patterns: [
      /\b(code\s?pin|mot de passe|identifiants|code\s?otp|code de confirmation|code secret|cvv)\b/i,
      /\b(enter your password|pin code|otp code|verification code|security code|secret pin)\b/i,
    ],
  },
  {
    id: "msg_reward_lure",
    dedupKey: "unrealistic_reward",
    category: "social_engineering",
    titleFr: "Promesse de gain ou prime inhabituelle",
    titleEn: "Unrealistic reward or prize promise",
    descFr: "Le contenu promet un gain financier, bonus ou loterie nécessitant une action immédiate.",
    descEn: "The content promises a cash prize, bonus, or lottery reward requiring immediate action.",
    weight: 18,
    patterns: [
      /\b(félicitations|felicitations|avez gagné|avez gagne|prime|bonus|loterie|récompense|recompense|cadeau gratuit|réclamez|reclamez)\b/i,
      /\b(congratulations|you(?:'ve| have)? won|claim your prize|cash reward|bonus payout)\b/i,
    ],
  },
  {
    id: "msg_payment_release_scam",
    dedupKey: "fake_payment_release",
    category: "payment_fraud",
    titleFr: "Confirmation de paiement suspecte avec demande de remise / validation",
    titleEn: "Suspicious payment confirmation requesting goods release or validation",
    descFr: "Formulation typique de fausse alerte Mobile Money incitant un marchand à livrer avant vérification réelle du solde.",
    descEn: "Pattern typical of spoofed Mobile Money alerts pressuring a merchant to release goods before checking actual balance.",
    weight: 22,
    minMatches: 2,
    patterns: [
      /\b(vous avez reçu|vous avez recu|paiement en attente|validation marchande|montant sera annulé|remettez le colis|livreur)\b/i,
      /\b(confirmez.*paiement|release the goods|pending payment|merchant verification)\b/i,
      /\b(fcfa|xaf|momo|orange\s?money|transfert)\b/i,
    ],
  },
  {
    id: "msg_fee_advance",
    dedupKey: "upfront_fee_request",
    category: "payment_fraud",
    titleFr: "Demande de frais préalables / avance financière",
    titleEn: "Upfront processing fee or advance payment demand",
    descFr: "Demande de frais de dossier, activation ou traitement préalable pour débloquer un emploi, prêt ou gain.",
    descEn: "Demands upfront administrative, activation, or processing fees for a job, loan, or payout.",
    weight: 22,
    patterns: [
      /\b(frais de dossier|frais de traitement|frais d'activation|frais d'inscription|envoyez.*\d+.*(?:fcfa|xaf)|payez avant)\b/i,
      /\b(application fee|processing fee|activation fee|upfront payment|send.*\$\d+.*first)\b/i,
    ],
  },
  {
    id: "msg_fake_recruitment",
    dedupKey: "recruitment_lure",
    category: "social_engineering",
    titleFr: "Indice d'offre d'emploi ou d'investissement atypique",
    titleEn: "Atypical recruitment or high-yield investment indicators",
    descFr: "Promesse d'embauche rapide sans entretien ou rendement garanti inhabituel.",
    descEn: "Promises rapid hiring without interviews or unusually guaranteed financial returns.",
    weight: 15,
    patterns: [
      /\b(sans entretien|salaire garanti|recrutement urgent|gain garanti|investissement sans risque|doubler votre argent)\b/i,
      /\b(no interview required|guaranteed salary|guaranteed return|risk-free investment|double your money)\b/i,
    ],
  },
];

export function analyzeMessageContent(text: string, lang: Language): SecurityFinding[] {
  if (!text.trim()) return [];
  const findings: SecurityFinding[] = [];

  for (const rule of MESSAGE_RULES) {
    const matchedTerms = new Set<string>();

    for (const rx of rule.patterns) {
      const flags = rx.flags.includes("g") ? rx.flags : `${rx.flags}g`;
      const globalRx = new RegExp(rx.source, flags);
      for (const m of text.matchAll(globalRx)) {
        matchedTerms.add(m[0].toLowerCase().trim());
      }
    }

    const threshold = rule.minMatches ?? 1;
    if (matchedTerms.size >= threshold) {
      findings.push({
        id: `${rule.id}_${findings.length + 1}`,
        dedupKey: rule.dedupKey,
        category: rule.category,
        title: lang === "fr" ? rule.titleFr : rule.titleEn,
        description: lang === "fr" ? rule.descFr : rule.descEn,
        severityWeight: rule.weight,
        confidence: matchedTerms.size >= 2 ? "high" : "medium",
        provenance: "observed_indicator",
        evidence: Array.from(matchedTerms).map((s) => `Matched phrase: "${s}"`),
        module: "MessageIntelligenceEngine",
      });
    }
  }

  return findings;
}