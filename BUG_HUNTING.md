# Bug hunting log

Tracks the bug hunt on TraceMail: what each commit on `fix/bug-hunting` changed and added, and the status of every finding.
Branch: `fix/bug-hunting`. Base: `main` at `06090e3`. Original hunt date: 2026-11-28; line numbers in the findings are from the old commit `340c5e2`.

## How to keep this file up to date

Every time a bug is found or fixed, update this file in the SAME commit as the change:
1. Add or update the finding in "Findings" (new bugs get the next number, in section G or a new section).
2. Set its status to `Open`, `Partly fixed <sha>` or `Fixed <sha>`. Use `(this commit)` while the sha is unknown and replace it with the real sha the next time this file changes.
3. Add a row to "Commit log" with what the commit changed (existing files) and added (new files/tests).
4. Run `npm run typecheck` and `npm test` (frontend and backend) and note anything that was not verified.

Legend for findings: [V] verified against backend code, [A] traced from code by a review agent and not re-checked.
Nothing here was run in a browser unless a line says so.

## Commit log

| Commit | What it fixed | Changed | Added |
|---|---|---|---|
| `06090e3` | Baseline: the README commit, rewritten so it no longer carries a Co-Authored-By trailer | none | none |
| `ee6cac6` | 1-7, 17-19, 47, 48, 52 and part of 51, 3: Forensics reads `risk.*`; Investigation loads the full record; binary SAFE/MALICIOUS logic replaced by the four-state verdict; inconclusive is grey, never green; softfail/neutral/none no longer look like a pass; Scanner shows the real confidence and evidence coverage | `api/emailMapper.ts` (keeps real auth results, exposes confidence, maps IOCs, `deriveEmailStatus`), `types/email.ts`, `ThreatRing.tsx`, `InvestigationWorkspace.tsx`, `EmailTable.tsx`, and the Investigation, Forensics, Scanner, Reports, Cases and Overview pages | `lib/verdict.ts` (single source for verdict and auth tone), `tests/verdict.test.ts` |
| `b337765` | 21-24, 27: no more stuck "Loading..."; failed loads offer Retry / Back to list; search and notification clicks switch email on every navigation; a 401 signs the user out | `api/api.ts` (`apiFetch`, `onUnauthorized`), `context/AuthContext.tsx`, six pages | `components/DetailLoadError.tsx`, `lib/useRouteEmailId.ts`, `tests/unauthorized.test.ts` |
| `086dff5` | Not a bug fix: agent guidance for the repo | none | `CLAUDE.md` (working principles, domain rules, git rules) |
| `d2f2ff0` | 46 and part of 26: identical polls no longer re-render the app; polling pauses in a hidden tab; the map keeps your pan/zoom | `context/ActiveCaseContext.tsx`, `pages/InfrastructurePage.tsx` | none |
| `0fac855` | 54, 57, 58: removed hard-coded "System Online" / version text and the fake relationship boxes; Gmail "poll failing" and "status unavailable" states | `components/layout/Sidebar.tsx`, `components/GmailStatusIndicator.tsx`, `api/api.ts` (`getBackendHealth`), `pages/InfrastructurePage.tsx` | none |
| `1ff7ad5` | 49, 40 (and docs for 41, 42): reports print in full; optional `TRUST_PROXY` for the secure cookie | `components/layout/Layout.tsx`, `index.css`, backend `app.ts`, `.env.example` | none |
| `d5a968a` | 61: 52 failing backend tests; adds coverage for the login gate | 11 backend test files now use a logged-in agent | `tests/helpers/auth.ts`, `tests/auth-gate.test.ts` |
| `7b21b35` | 8, 10, 12, 15, 53, 55 and part of 13: attachment size, look-alike link match, Reply-To, 0% confidence, country badge, stale graph on switch | `pages/ForensicsPage.tsx`, `IndicatorsPage.tsx`, `InfrastructurePage.tsx`, `AIInvestigationPage.tsx` | `lib/domainMatch.ts`, `tests/domainMatch.test.ts` |
| `ee9723a` | Adds this file and the rule to keep it updated | `CLAUDE.md` | `BUG_HUNTING.md` |
| `53d364a` | 9, 14: Indicators no longer calls anything "Verified"; look-alike and DNS rows use real data; one honest "Extracted At" time | `pages/IndicatorsPage.tsx` | none |
| `df2c3d1` | 11, 16: technical anomalies (SPF/DKIM/DMARC, Message-ID) split from identity anomalies; Display Name only red for display-name anomalies; "Not applicable" / "Inconclusive" / "Error" categories labelled as such | `pages/ForensicsPage.tsx`, `pages/AIInvestigationPage.tsx`, `lib/investigationView.ts` | `lib/anomalies.ts`, `tests/anomalies.test.ts` |
| (this commit) | 51 and part of 20: Overview refetches when the shared poll sees a change, "Critical Threats" renamed "Malicious", dates shown as UTC and sorted as instants everywhere; Cases says "N+" once the 200-email list is full | `pages/OverviewPage.tsx`, `pages/CasesPage.tsx`, `components/CaseSelector.tsx`, `components/EmailTable.tsx`, `components/InvestigationWorkspace.tsx`, `pages/InvestigationPage.tsx`, `pages/ScannerPage.tsx`, `pages/ForensicsPage.tsx` | `lib/dates.ts`, `tests/dates.test.ts` |

## Current checks (last run on this branch)

- Findings: 35 fixed, 7 partly fixed or documented, 19 open (61 total). Recount when you update the list.
- Frontend `npm test`: 44 pass. Backend `npm test`: 306 pass.
- Frontend `npm run typecheck`: one error, the old `cytoscape.Stylesheet` one (finding 59, left alone on purpose). Backend typecheck is clean.
- Lint: the original `no-explicit-any` errors remain; no new ones were added.

## Findings

### A. Wrong or misleading data (fix first)
1. **[Fixed ee6cac6]** [V] `ForensicsPage.tsx:33-38, 207-210, 145-151`: reads top-level `score`, `level`, `classification`. Backend nests them under `risk` (`EmailRecord` has no top-level score; `types.ts` ~475-490). Result: every email shows score 0, "Unknown", green "safe" icon. `normalizeEmailStatus('')` returns 'safe'.
2. **[Fixed ee6cac6]** [V] `InvestigationPage.tsx`: only uses the list summary via `getEmail` from `ActiveCaseContext`, never fetches detail. Shows summary placeholder "Data loaded from summary API.", SPF/DKIM/DMARC red NONE, 0 IOCs, no infra data, no whyFlagged.
3. **[Partly fixed ee6cac6 (verdict/auth chips; preview still lists summary-only fields)]** [A] `ForensicsPage.tsx:744-805` (`renderForensicsPreview`): same cause as 2. Preview shows N/A headers, red NONE auth chips, green "No sender anomalies", "Attachments 0" as if they were findings.
4. **[Fixed ee6cac6]** [V] `InvestigationPage.tsx`: `isThreat = threatScore >= 60`, so the verdict is only "MALICIOUS" or "SAFE". A score-40 or inconclusive email reads "SAFE".
5. **[Fixed ee6cac6]** [V] `ScannerPage.tsx`: "Confidence" is computed as `min(99, round(threatScore*0.9 + 8))`. Real `risk.confidence` and `evidenceCoverage` are never mapped. Score 0 shows 8%. Result badges are always `danger` variant, even for legitimate mail.
6. **[Fixed ee6cac6]** [V] `emailMapper.ts`: `authResult` maps anything not 'pass'/'fail' to 'none'. Backend `AuthResult` also has softfail, neutral, temperror, permerror, unknown. `types/email.ts:84-86` types spf/dkim/dmarc as `'pass'|'fail'|'none'`. `AuthChip` (`InvestigationWorkspace.tsx:233`) treats everything except 'pass' as red/fail.
7. **[Fixed ee6cac6]** [V] `ScannerPage.tsx`: DKIM danger flag tests `=== 'none'` while SPF/DMARC test `=== 'fail'`. Inconsistent.
8. **[Fixed 7b21b35]** [V] `ForensicsPage.tsx:644`: `att.size`, backend field is `sizeBytes` (`types.ts:40`). Size always "Unknown". Local type at ~:50 declares `size/hash/contentType`, none exist in backend (`mimeType`, `sizeBytes`, `sha256`).
9. **[Fixed (this commit)]** [A] `IndicatorsPage.tsx:90, 96-98`: IP counted "Verified/clean" when GeoIP lookup succeeded. Domain "clean" when WHOIS available even if `domainAgeDays` null. 'malicious' never assigned, so the Malicious stat is always 0. Hashes/emails always "Unavailable".
10. **[Fixed 7b21b35]** [V] `IndicatorsPage.tsx:215`: `hostname.endsWith(senderDomain)` so `evil-paypal.com` "matches" `paypal.com`. Needs `=== d || endsWith('.'+d)`.
11. **[Fixed (this commit)]** [A] `ForensicsPage.tsx:219, 440-441, 452`: technical anomalies (spf_fail etc.) shown under "Identity Anomalies"; Display Name row red with note "SPF fail".
12. **[Fixed 7b21b35]** [A] `ForensicsPage.tsx:442`: Reply-To shows "N/A / Differs from From address" when absent; raw header vs bare address gives false mismatch. `parsedEmail.replyTo` unused.
13. **[Partly fixed 7b21b35 (attachments only; "No flags raised" and null `authentication` still open)]** [A] `ForensicsPage.tsx:218, 227, 653, 680`: null `parsedEmail`/`risk` shown as "No attachments detected" / "No flags raised" with green checks. `authentication` null shows "none".
14. **[Fixed (this commit)]** [A] `IndicatorsPage.tsx:122-123, 189-190`: First/Last Seen both = scan time. "Look-alike" reads `ioc.tags` (always `[]`), never `domainAnalysis.domains[].lookalikeOf`. "DNS Information" hard-coded null though `domainIntelligence.resolvedIps` exists.
15. **[Fixed 7b21b35]** [A] `AIInvestigationPage.tsx:277` (backend `riskEngine.ts` ~302): backend returns `confidence: 0` when score is null; page shows "0%" next to "N/A".
16. **[Fixed (this commit)]** [A] `AIInvestigationPage.tsx:589-610, 658`: NOT_APPLICABLE / INCONCLUSIVE categories shown as "Unavailable"; text "No reliable assessment was returned" is wrong for "nothing to check".
17. **[Fixed ee6cac6]** [V] `InvestigationWorkspace.tsx:129, 135, 153`: `isThreat = threatScore >= 60` drives badge and score colour. Same binary logic as 4. Safe/inconclusive show the neutral badge, suspicious (35-59) is not flagged.
18. **[Fixed ee6cac6]** [V] `EmailTable.tsx:259-263`: threshold colours (80/60/35) ignore `status`. Inconclusive (score defaults 0) renders green 0.
19. **[Fixed ee6cac6]** [V] `CasesPage.tsx:389, 407`: same `>= 60` binary for badge and score colour.
20. **[Partly fixed (this commit): count is labelled "N+" when capped; the two sources can still differ]** [V] `CasesPage.tsx:429`: "N other emails in CASE" counts only the first 200 loaded emails and uses `caseId` equality, while the Likely Related Campaign block uses a different source (`getRelatedEmails`). Two numbers can disagree.

### B. Dead ends, races, state
21. **[Fixed b337765]** [A] `AIInvestigationPage.tsx:169-174, 195-199`; `ForensicsPage.tsx:264-288`; `IndicatorsPage.tsx:255-287`: early `return` when selection cleared never resets `isLoadingDetails` / `detailsError`. Clear during a fetch leaves "Loading…" forever and the selector hidden (`hideCaseSelector={!activeEmail}`).
22. **[Fixed b337765]** [A] Same pages: after a failed fetch (404/401/network) `activeEmail` becomes null, selector hidden, error branch wins. No retry, no way back except leaving the page. Stale data of the previous email also kept.
23. **[Fixed b337765]** [V] `InfrastructurePage.tsx:~178-225`: same pattern (`!id` branch resets related/graph/details but not `isLoadingDetails`/`detailsError`; selector hidden while loading). Correction after full read: `ReportsPage` is NOT affected, because it decides on `activeEmail` (derived from the selected id) before `reportLoading`.
24. **[Fixed b337765]** [V] `location.state?.emailId` read only in `useState` initialiser: `InvestigationPage`, `AIInvestigationPage`, `ForensicsPage`, `IndicatorsPage`, `InfrastructurePage`, `ReportsPage`. `GlobalSearch` and `NotificationsPanel` navigate to `/investigation` with state, so clicking a result while already on Investigation changes nothing.
25. **[Open]** [V] `ActiveCaseContext.tsx`: `refreshEmails()` has an in-flight guard. After a scan, `await refreshEmails()` can return without the new email, so the next page may not find it for up to ~4 s.
26. **[Partly fixed d2f2ff0 (comment corrected, polling pauses when the tab is hidden; backend re-parse cost remains, see 43)]** [V] `ActiveCaseContext.tsx`: poll interval is 4 s but the comment says 10 s. Polls even when the tab is hidden or on the login page. Each poll makes the backend re-read and re-parse every stored email.
27. **[Fixed b337765]** [V] `api.ts` / `AuthContext.tsx`: no global 401 handling. Sessions are in memory (backend `express-session` default store), so a backend restart leaves the UI "authenticated" while every call fails.
28. **[Open]** [V] `LoginPage.tsx`/`AuthContext.tsx`: any login failure (including network down) shows "Invalid username or password".
29. **[Open]** [V] `ScannerPage.tsx`: `calculateSha256` uses `crypto.subtle`, which is undefined on non-secure origins (http on a LAN IP). The promise rejects unhandled, `hashReady` never becomes true, Start Analysis stays disabled. Hash is not needed to scan. Also no stale-guard: picking file B quickly after A can show A's hash.
30. **[Open]** [V] `ScannerPage.tsx`: no fetch timeout / abort. A hung backend call sticks at 95% with no cancel. Errors show only "Scan failed: <status>"; backend error message body is ignored (e.g. 413 oversize).
31. **[Open]** [V] `ScannerPage.tsx`: drag-and-drop skips the `.eml` check and size limit (only the picker has `accept`). Whole file read into memory for hashing.
32. **[Open]** [V] `ScannerPage.tsx`: `setTimeout`/`clearInterval` side effects inside a `setProgress` updater (impure under StrictMode). Dropzone has `role=button tabIndex=0` but no `onKeyDown`.
33. **[Open]** [V] `App.tsx`: protected `<Routes>` has no catch-all. Unknown path renders blank.
34. **[Open]** [A] `AIInvestigationPage.tsx:219, 233`: while switching A to B the selector shows A; `getEmail()` only searches the 200 newest list items, so an older email shows "No Case Selected".

### C. Notifications, search, misc UI
35. **[Open]** [V] `NotificationsPanel.tsx`: "most recent" = `emails[0]`, ordered by the email's Date header (`parsedEmail.date ?? createdAt`), not scan time. A newly scanned old email is not "new". "ml_unavailable" title says "External intelligence unavailable" while message says ML. `ai_unavailable` / `ml_unavailable` read fields (`aiStatus`) that the list summary never contains, so they never fire. "Critical threat" fires for any `malicious` status.
36. **[Open]** [V] `emailMapper.ts`: `sender.split('@')` for senderName. Backend `formatAddress` returns the bare email or displayName, so name falls back to the local part.
37. **[Open]** [V] `api.ts` `getEmails`: `limit: 200`, no pagination. Overview/Cases/Table silently ignore emails beyond 200.
38. **[Open]** [V] `package.json`: `@supabase/supabase-js` installed, unused. Package name is a starter name.
39. **[Open]** [V] `ScannerPage.tsx` sample email: header date "Sat, 23 Aug 2026" is a Sunday; no Received/Message-ID/auth headers, so the demo mostly shows missing evidence.

### D. Backend and deployment
40. **[Fixed 1ff7ad5 (opt-in `TRUST_PROXY`)]** [V] `app.ts`: `cookie.secure` is true in production but `app.set('trust proxy', …)` is never called. Behind a TLS-terminating proxy (Render, Railway, Nginx) the secure session cookie is never set, so login does not stick.
41. **[Documented 1ff7ad5 (no code change: deploy frontend and API on one origin)]** [V] `app.ts`: `cors()` has no `credentials: true`, and `api.ts` uses relative `/api/v1` with no base-URL env. Frontend and backend on different hosts will not work. Needs a same-origin proxy.
42. **[Partly addressed 1ff7ad5 (`.env.example` now says to set `SESSION_SECRET`; no rate limit or session regeneration yet)]** [V] `auth.ts`: no rate limit or lockout on `/auth/login`. No session regeneration on login. `SESSION_SECRET` falls back to a hard-coded dev secret.
43. **[Open]** [V] `emailStore.ts` `listEmailSummaries`: reads and parses every `parsed.json` on every list call; with the 4 s poll this is O(n) disk work per tab every 4 s.
44. **[Open]** [V] `emails.ts:~123-135`: indentation on `const archetype` / `const consistency` is inconsistent (cosmetic).
45. **[Open]** [V] Repo: GitHub About description is the single letter "s". Folder name `backend-batch3.5` is a work-in-progress label. `.env.example` lacks the login variables (per README).

### E. Coverage (original pass)
Read in full by me: every frontend file under `FRONTEND/src` except `lib/utils.ts`, `main.tsx` and small type files. This pass (2026-11-28) covered OverviewPage, ThreatRing, investigationView.ts, InfrastructurePage, InfrastructureMap, ReportsPage, InvestigationShell, CaseSelector, InvestigationNavigation, GmailStatusIndicator, ProfilePanel, Layout, Sidebar, ThemeContext, RiskRadar, SectionPanel, Primitives, types/infrastructure.ts.
Read by review agents only (my spot checks agreed): AIInvestigationPage, ForensicsPage, IndicatorsPage.
Clean, no real bugs found: RiskRadar, SectionPanel, Primitives, ThemeContext, ProfilePanel (logout already clears state on failure), InvestigationNavigation, investigationView.ts (sound; the pages just do not use it).
Still NOT read: backend analyzers, `gmailClient.ts` beyond the status fields, `compliance.ts`, `upload.ts`, `emailIngestPipeline.ts`, `password.ts` timing-safe compare, backend tests.

### F. Findings from the "not fully covered" pass
46. **[Fixed d2f2ff0]** [V] `InfrastructurePage.tsx:239, 312` + `InfrastructureMap.tsx:69, 84-94`: `candidateGeo` is rebuilt on every render and passed as `points`. `ActiveCaseContext` replaces `availableEmails` every 4 s (`setAvailableEmails` unconditional), so this page re-renders every 4 s, `FitToPoints` re-runs, and the map snaps back to fit-bounds. A user's pan/zoom is undone every few seconds. Fix: `useMemo` the filtered array and skip `setAvailableEmails` when the list is unchanged.
47. **[Fixed ee6cac6]** [V] `ReportsPage.tsx:469`: `AuthMini` treats only 'fail' and 'none' as failures. softfail, neutral, temperror, permerror and the 'unavailable' fallback render as a GREEN check. A softfail shows as passed.
48. **[Fixed ee6cac6]** [V] `ReportsPage.tsx:160, 180-181`: verdict badge is binary (`score >= 60`), and the classification badge is always `danger`, even for "legitimate". `ReportsPage.tsx:487-511` (preview): Evidence Count is `email.indicators.length` (always 0 from the list row), Report Status is hard-coded "Generated".
49. **[Fixed 1ff7ad5 (not checked in a real print preview)]** [V] Print: `ReportsPage.tsx:119` calls `window.print()`, but `Layout.tsx` is `h-screen overflow-hidden` with the scroll inside `<main>`, and `index.css` has no `@media print` rules. Likely prints only the first screen of the report. Test in print preview.
50. **[Open]** [V] `ReportsPage.tsx:140`: shows the table picker when `activeEmail` is null. `activeEmail` comes from the 200-item list, so an email id that is not in the list (older than the 200 newest, or poll not finished) shows the picker while the report fetch runs unseen.
51. **[Fixed ee6cac6 (score colour) and (this commit)]** [V] `OverviewPage.tsx:~323`: `scoreColor` uses score bands only, so an inconclusive email (score defaults to 0) is green. "Critical Threats" counts `status === 'malicious'`, which is not the same as risk level critical. Fetches the list once on mount while the sidebar context polls, so counts can be stale until re-mount. Sort is `localeCompare` on the raw date string; display shows raw ISO text (also in `CaseSelector`, `EmailTable`).
52. **[Fixed ee6cac6]** [V] `ThreatRing.tsx:101-107, 120-153, 208` with `emailMapper.ts:39`: unknown or inconclusive results get `riskLevel = 'UNKNOWN'`, so `isThreat` is false and the Scanner result ring is emerald green showing 0. Inconclusive looks safe.
53. **[Fixed 7b21b35]** [V] `InfrastructurePage.tsx:136`: `flag = country.substring(0, 2).toUpperCase()`. The GeoIP API returns full names (`geoipClient.ts:74`, `obj.country`), so "United States" shows "UN", "China" shows "CH" (Switzerland's code), "Germany" shows "GE".
54. **[Fixed 0fac855]** [V] `InfrastructurePage.tsx:108-150, 283-288, 439`: all nodes are hard-coded `status: 'unknown'`, edges always `[]`, so the "Infrastructure Relationships" card is a set of unconnected boxes with hard-coded x/y that sits above the real Cytoscape graph. Every candidate IP card is stamped "Observed In: Received chain / header IP" regardless of its real source. The legend and Verified/Suspicious/Malicious labels can never appear.
55. **[Fixed 7b21b35]** [V] `InfrastructurePage.tsx:184-224`: the effect resets `relatedEmails` and `emailGraph` only when the selection is cleared. Switching A to B keeps A's graph and campaign data under B's header until B's responses arrive. (The `key={emailId}` remount resets child state, so the old "suspicious-only stuck" worry does not apply.)
56. **[Open]** [V] `InfrastructureMap.tsx:138`: `key={geo.ip}` collides if one IP is listed twice. Basemap tiles come from `tile.openstreetmap.org`, so an offline demo shows a blank map.
57. **[Fixed 0fac855]** [V] `GmailStatusIndicator.tsx:53-67`: backend sets `lastPollAt` on failed polls too (`gmailClient.ts:222-223`, count null), so a failing poll cycle still shows a green "Live Gmail: connected". Only the tooltip says it failed. A failed status request also keeps the last state forever.
58. **[Fixed 0fac855]** [V] `Sidebar.tsx:90-98`: "System Online" green dot, "ENGINE v4.2.1" and "SIG: 2026.08.23" are hard-coded. It reads online even when the backend is down.
59. **[Open]** [V] Typecheck error `TS2724` at `InfrastructurePage.tsx:645`: `] as cytoscape.Stylesheet[]` and the installed cytoscape types have no `Stylesheet`. tsc suggests `StylesheetCSS`; check which of `StylesheetStyle` / `StylesheetJson` the installed version exports, or drop the cast.
60. **[Open]** [V] `CaseSelector.tsx`: no Escape or arrow-key handling; `inconclusive` rows have no left-border style (nit).

### Suggested fix order (original, 2026-11-28)
1. A1, A2, A4, A5, A6, F47, F52: the data and verdict bugs a judge sees on first click (wrong score on Forensics, placeholder Investigation page, binary SAFE verdict, invented confidence, softfail shown as pass, inconclusive shown green).
2. B21-B24 and B27: dead-end states.
3. F46 (map snapping back every 4 s) together with B26 (unconditional 4 s re-render): one change to `ActiveCaseContext` fixes the cause.
4. D40-D41 before any deployed demo; F49 print preview before showing the report.
5. F58, F54, F57: static or fake status text a judge can catch.
6. Typecheck error (F59) and the lint `any` pile.

### G. Found while fixing
61. **[Fixed d5a968a]** 52 of 302 backend tests failed because 11 test files called routes behind `requireAuth` without logging in (401). The login gate itself had no tests.
