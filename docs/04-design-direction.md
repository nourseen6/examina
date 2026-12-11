# eXamina — Design Direction (v1, agreed look)

The live reference is the clickable prototype in [`design/prototype/`](../design/prototype/). This page explains the choices behind it.

**Goal:** eXamina should feel like a prestigious university product, a "wow" first impression, while staying calm and readable during long exams and dense admin work.

## Inspiration (Pinterest)

| Reference | What we took |
|---|---|
| University site concept (campus photo, black sections, blue ribbon) | Full-bleed campus photography, the blue ribbon as our signature, black and navy surfaces |
| "UNIVET" university theme | Huge outlined serif word behind the campus photo on the landing page |
| "Study Companion" dashboard | Fully dark app, photo banner at the top of each dashboard, glass cards, a big timer |
| "Pergamum University" | Classic serif display type on dark, cinematic night tones |

## Signature elements

- **Campus photography** (RST aerial view and the blue-glass facade) behind the landing hero, the sign-in page and each dashboard banner.
- **Blue ribbon** with a notched end: landing hero, banners, the "sealed" exam card and the active item in the sidebar.
- **Cinzel display type** for titles; Inter for everything you read; JetBrains Mono for hashes, receipts and timers.
- **Glass cards** on deep navy, with hairline borders.
- **The eXamina mark:** the X drawn as a cross stroke plus a blue check stroke.

## Tokens

| Token | Value | Use |
|---|---|---|
| Ink 950 | `#040A15` | Page background |
| Ink 850 | `#0A1730` | Solid cards |
| Glass | `rgba(14,31,63,.58)` + blur | Cards over photos and gradients |
| Blue | `#2F6BFF` | Primary actions, focus, exam days |
| RST blue | `#1E56C8` | The ribbon |
| Sky | `#8DB4FF` | Accent text on dark |
| Text | `#EEF2FA` / `#AAB7D0` / `#7787A6` | Primary / secondary / hint |
| Amber | `#F3B23C` | Timers, warnings, integrity alerts only |
| Green / Red | `#3CCB94` / `#F2665C` | Status only |

Radius 16px for cards and 10–12px for controls; pill buttons on public pages.

## Rules

- Photos sit behind headers only, never behind tables or questions.
- The exam room has no photos, no motion and no distractions: just the question, a big timer and autosave status.
- Contrast stays at WCAG AA or better for all body text.
- No inline scripts and no third-party assets in the final app (CSP). Fonts and photos are self-hosted.
- Demo data is always fictional.

## Screens in the prototype

Landing · Sign in + two-step verification · Student dashboard · Exam room · Instructor overview · Admin Security Evidence Center.

Still to design in the same style during the build: exam lobby, receipt page, results, exam builder (full), grading workspace, integrity report, users and roles, ledger detail.
