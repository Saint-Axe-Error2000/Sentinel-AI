export interface TrustedOrganization {
  id: string;
  name: string;
  aliases: string[];
  category: "mobile_money" | "bank" | "government" | "marketplace" | "telecom";
  officialDomains: string[];
  notes: string;
}

/**
 * Local reference registry for Cameroon & Francophone Africa plus major global platforms.
 * Presence in this list does NOT prove an organization is compromised or fraudulent;
 * it only allows checking whether a linked domain matches known official domains.
 */
export const TRUSTED_ORGANIZATIONS: TrustedOrganization[] = [
  {
    id: "orange_cm",
    name: "Orange Cameroun / Orange Money",
    aliases: ["orange money", "orange cameroun", "om cameroun", "orange.cm"],
    category: "mobile_money",
    officialDomains: ["orange.cm", "orange.com"],
    notes: "Official Orange Cameroon telecom & Mobile Money domain reference.",
  },
  {
    id: "mtn_cm",
    name: "MTN Cameroon / MTN MoMo",
    aliases: ["mtn momo", "mtn mobile money", "mtn cameroun", "mtn.cm", "mobile money"],
    category: "mobile_money",
    officialDomains: ["mtn.cm", "mtn.com", "momodeveloper.mtn.com"],
    notes: "Official MTN Cameroon & MoMo domain reference.",
  },
  {
    id: "express_union",
    name: "Express Union",
    aliases: ["express union", "eu mobile"],
    category: "mobile_money",
    officialDomains: ["expressunion.net"],
    notes: "Regional financial transfer reference.",
  },
  {
    id: "wave_mobile",
    name: "Wave Mobile Money",
    aliases: ["wave", "wave mobile money"],
    category: "mobile_money",
    officialDomains: ["wave.com"],
    notes: "Regional Mobile Money operator.",
  },
  {
    id: "afriland",
    name: "Afriland First Bank",
    aliases: ["afriland", "afriland first bank", "sara banking"],
    category: "bank",
    officialDomains: ["afrilandfirstbank.com"],
    notes: "Cameroonian commercial bank reference.",
  },
  {
    id: "uba_group",
    name: "UBA Cameroon",
    aliases: ["uba", "united bank for africa", "uba cameroon"],
    category: "bank",
    officialDomains: ["ubacameroon.com", "ubagroup.com"],
    notes: "Commercial bank reference.",
  },
  {
    id: "minpostel_antic",
    name: "ANTIC / MINPOSTEL",
    aliases: ["antic", "cirt.cm", "minpostel"],
    category: "government",
    officialDomains: ["antic.cm", "minpostel.gov.cm"],
    notes: "Cameroon ICT & cybersecurity agency reference.",
  },
  {
    id: "dhl",
    name: "DHL Express",
    aliases: ["dhl", "dhl express"],
    category: "marketplace",
    officialDomains: ["dhl.com"],
    notes: "Global logistics reference often impersonated in delivery phishing.",
  },
];

export const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "cutt.ly",
  "rb.gy",
  "shorturl.at",
  "tiny.cc",
]);