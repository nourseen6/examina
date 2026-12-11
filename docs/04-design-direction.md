# eXamina — Design Direction (draft)

Inspiration: a university website concept on Pinterest (cinematic campus photography, classic serif titles, black sections, a blue ribbon accent, glass cards, news grid, calendar widget).
Goal: eXamina should feel like a **prestigious university product**, not a student template, and stay fast and readable for long exams and dense admin pages.

## What we take from the inspiration

| Inspiration element | How eXamina uses it |
|---|---|
| Full-bleed campus photo with dark overlay | Landing, login and the student lobby header. **We take our own photos of the RST campus** (original, no copyright issues) |
| Classic serif titles (Trajan-like) | Display font for page titles and the landing hero only |
| Blue ribbon / bookmark with a notched end | **Our signature element:** the landing ribbon, the active item in the sidebar, the "Sealed" badge on exam papers and receipts |
| Black and navy sections | App sidebar and the exam room ("focus mode") |
| Translucent dark cards with icons | Feature cards on the landing page, stat cards in the lobby |
| News grid + calendar widget | Student dashboard: upcoming exams calendar, announcements, recent results |

## What we deliberately don't copy

- **Photos behind data.** Tables, grading and admin pages use a clean light surface. Photo backgrounds behind dense content hurt readability.
- **Tiny low-contrast text.** All body text meets WCAG AA contrast.
- **External font and image CDNs.** Fonts and images are self-hosted, because our strict Content Security Policy blocks third-party sources. The design follows the security rules.

## Tokens

| Token | Value | Use |
|---|---|---|
| Ink | `#0A1628` | Sidebar, focus mode, headings on light |
| Navy | `#0B1F3A` | Cards on dark, hero overlay |
| RST Blue | `#1E56C8` | Ribbon, primary buttons, links, active states |
| Sky | `#6EA1FF` | Accent on dark backgrounds |
| Paper | `#F6F4EF` | App background (light pages) |
| Surface | `#FFFFFF` | Cards and tables |
| Amber | `#B7791F` | Timers and warnings only |
| Success / Danger | `#1F7A4C` / `#B42318` | Status only |

**Type:** Cinzel or Cormorant Garamond (display titles) · Inter (UI and body) · JetBrains Mono (hashes, receipt codes).
**Shape:** 12px card radius, 8px controls, pill buttons on the landing page only.
**Motion:** subtle 150–200 ms fades; nothing moves inside the exam room.

## Screens

**Public:** landing (hero, features, how it works, trust section) · login + 2FA · verify a receipt.
**Student:** dashboard (next-exam ribbon card with countdown, calendar of exam days, announcements, recent results) · exam lobby · exam room (dark focus mode) · receipt · results.
**Instructor:** dashboard (my exams, to-grade queue, calendar) · exam builder · question bank · grading workspace · integrity report.
**Admin:** overview (users, active exams, security alerts) · users and roles · security event log · Security Evidence Center (test runs + metrics) · grade-ledger verification.

All admin and instructor pages share one layout: dark sidebar, page title + one primary action, filters row, then a table or cards.
