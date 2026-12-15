# eXamina UI prototype (v1)

The agreed look of eXamina. The real Flask templates must match these pages; when in doubt, copy the markup and classes from here.

| Page | File |
|---|---|
| Landing | `index.html` |
| Sign in + two-step verification | `login.html` |
| Student sign-up (no role field) | `signup.html` |
| Student dashboard | `student.html` |
| Exam room (focus mode) | `exam.html` |
| Instructor overview | `instructor.html` |
| Admin · Security Evidence Center | `admin.html` |

Shared design system: `assets/examina.css` (tokens + components) and `assets/examina.js` (icons, timers, interactions).

## Motion

Entrance (slow zoom on the campus photo, letter-by-letter title, dropping ribbon), scroll reveals with stagger, cursor spotlight and glowing edges on cards, 3D tilt on showcase cards, magnetic and shining buttons, count-up numbers, ticking countdown digits, a live security ticker. The exam room stays calm on purpose, and everything turns off for users who prefer reduced motion.

## Roles

One sign-in for everyone; the server decides the role. Students self-register (no role field), instructors are invited by an admin, admins exist only on the server.

## Open it

Any static server from the repo root works, for example:

```bash
python -m http.server 8765
# then open http://localhost:8765/05_Web_Design/prototype/index.html
```

## Before the real build

- **Photos** are loaded from the official RST website for now. They need to be stored inside the app (CSP blocks third-party images), or replaced with our own campus photos.
- **Fonts** (Cinzel, Inter, JetBrains Mono, all OFL-licensed) load from Google Fonts here. The app self-hosts them for the same CSP reason.
- **No inline scripts:** all behaviour lives in `examina.js`, so the app can ship `script-src 'self'`.
- All names, IDs and numbers are fictional demo data.
