type P = { size?: number };
const S = ({ size = 20, children }: P & { children: React.ReactNode }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">{children}</svg>
);
export const ShieldCheck = (p: P) => <S {...p}><path d="M12 3l7 3v5c0 4.4-3 7.4-7 9-4-1.6-7-4.6-7-9V6l7-3z" /><path d="M9 12l2 2 4-4" /></S>;
export const Lock = (p: P) => <S {...p}><rect x="5" y="10.5" width="14" height="9.5" rx="2.5" /><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5" /></S>;
export const Activity = (p: P) => <S {...p}><path d="M4 12h3l2.5 6 4-13 2.5 7H20" /></S>;
export const Pause = (p: P) => <S {...p}><path d="M9 5v14M15 5v14" /></S>;
export const Play = (p: P) => <S {...p}><path d="M7 5l12 7-12 7z" /></S>;
export const ChevronRight = (p: P) => <S {...p}><path d="M9 6l6 6-6 6" /></S>;
export const ChevronLeft = (p: P) => <S {...p}><path d="M15 6l-6 6 6 6" /></S>;
export const Check = (p: P) => <S {...p}><path d="M5 13l4 4L19 7" /></S>;
export const X = (p: P) => <S {...p}><path d="M6 6l12 12M18 6L6 18" /></S>;
export const BadgeCheck = (p: P) => <S {...p}><path d="M12 3l2 1.6 2.5-.3 1 2.3 2.3 1-.3 2.5L21 12l-1.5 2 .3 2.5-2.3 1-1 2.3-2.5-.3L12 21l-2-1.6-2.5.3-1-2.3-2.3-1 .3-2.5L3 12l1.5-2-.3-2.5 2.3-1 1-2.3 2.5.3z" /><path d="M9 12l2 2 4-4" /></S>;
export const Bot = (p: P) => <S {...p}><rect x="4" y="8" width="16" height="12" rx="3" /><path d="M12 8V4M8 14h.01M16 14h.01" /></S>;
export const Alert = (p: P) => <S {...p}><path d="M12 3l9 16H3z" /><path d="M12 10v4M12 17h.01" /></S>;
