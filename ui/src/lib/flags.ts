import { tr } from "./i18n.svelte";

/** Offline flag badge + country display helper (zero network calls, bilingual TH/EN) */
export function countryFlagBadge(code: string | null | undefined): {
  emoji: string;
  code: string;
  label: string;
} {
  const cc = (code || "--").toUpperCase();
  if (cc === "LO") return { emoji: "🏠", code: "LO", label: tr("ภายในเครื่อง (Loopback)", "Loopback") };
  if (cc === "LN") return { emoji: "🖧", code: "LAN", label: tr("วงแลน (Local LAN)", "Local LAN") };
  if (cc === "MC") return { emoji: "📡", code: "MC", label: tr("มัลติแคสต์ (Multicast)", "Multicast") };
  if (cc.length !== 2 || cc < "AA" || cc > "ZZ") {
    return { emoji: "🌐", code: "--", label: tr("ไม่ทราบ", "Unknown") };
  }

  // Convert ISO 3166-1 alpha-2 to Regional Indicator Flag Emoji
  const first = 0x1f1e6 + (cc.charCodeAt(0) - 65);
  const second = 0x1f1e6 + (cc.charCodeAt(1) - 65);
  const pair = COUNTRY_NAMES[cc];
  return {
    emoji: String.fromCodePoint(first, second),
    code: cc,
    label: pair ? tr(pair[0], pair[1]) : cc,
  };
}

const COUNTRY_NAMES: Record<string, [string, string]> = {
  TH: ["ไทย", "Thailand"],
  US: ["สหรัฐอเมริกา", "United States"],
  SG: ["สิงคโปร์", "Singapore"],
  JP: ["ญี่ปุ่น", "Japan"],
  KR: ["เกาหลีใต้", "South Korea"],
  HK: ["ฮ่องกง", "Hong Kong"],
  TW: ["ไต้หวัน", "Taiwan"],
  GB: ["สหราชอาณาจักร", "United Kingdom"],
  DE: ["เยอรมนี", "Germany"],
  NL: ["เนเธอร์แลนด์", "Netherlands"],
  FR: ["ฝรั่งเศส", "France"],
  CH: ["สวิตเซอร์แลนด์", "Switzerland"],
  SE: ["สวีเดน", "Sweden"],
  FI: ["ฟินแลนด์", "Finland"],
  AU: ["ออสเตรเลีย", "Australia"],
  CA: ["แคนาดา", "Canada"],
  CN: ["จีน", "China"],
  RU: ["รัสเซีย", "Russia"],
  IN: ["อินเดีย", "India"],
  VN: ["เวียดนาม", "Vietnam"],
  MY: ["มาเลเซีย", "Malaysia"],
  ID: ["อินโดนีเซีย", "Indonesia"],
  CY: ["ไซปรัส", "Cyprus"],
  IE: ["ไอร์แลนด์", "Ireland"],
  BR: ["บราซิล", "Brazil"],
  KP: ["เกาหลีเหนือ", "North Korea"],
  IR: ["อิหร่าน", "Iran"],
};
