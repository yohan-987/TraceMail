# CLAUDE.md

Guidance for AI coding agents working in TraceMail (SIH26106, email threat
forensics). The first part is a condensed, reworded version of the four
principles from github.com/forrestchang/andrej-karpathy-skills (a third-party
summary of Andrej Karpathy's remarks on LLM coding mistakes). The second part
is specific to this repo.

These rules lean toward caution over speed. For trivial edits, use judgment.

## Working principles

1. **Think before coding.** State assumptions. If a request has more than one
   reasonable reading, say so instead of picking one silently. If something is
   unclear, ask before implementing. Push back when a simpler approach exists.
2. **Keep it simple.** Write the least code that solves the stated problem. No
   speculative features, no abstractions for single-use code, no
   configurability nobody asked for, no handling of cases that cannot occur.
3. **Make surgical changes.** Every changed line should trace to the request.
   Do not reformat, refactor or "improve" neighbouring code. Match the existing
   style. Remove only the imports and helpers your own change made unused;
   mention unrelated dead code instead of deleting it.
4. **Work toward a checkable goal.** Turn the task into something verifiable
   (a failing test that passes afterwards, typecheck and tests green before and
   after a refactor). For multi-step work, write the plan as steps with a
   check for each.

## Project facts

- `FRONTEND/`: React 18 + Vite + TypeScript + Tailwind.
  Run from `FRONTEND/`: `npm run typecheck`, `npm test`, `npm run lint`,
  `npm run build`.
- `backend-batch3.5/backend/`: Node + Express 4 + TypeScript, filesystem
  persistence. Run from there: `npm run typecheck`, `npm test`, `npm run dev`.
- The API lives under `/api/v1`. The email list endpoint returns a thin
  summary; `GET /emails/:emailId` returns the full record (nested `risk`,
  `authentication`, `parsedEmail`, `infrastructure`, ...). Do not render
  fields from the summary that only exist on the detail record.

## Domain rules (do not break these)

- **Missing evidence is not safe evidence.** A null risk score, a missing
  classification or a failed fetch is `inconclusive`, never `safe`, never `0`,
  and never green.
- The UI verdict is the four-state `EmailStatus` (`safe | suspicious |
  malicious | inconclusive`). Derive it with `deriveEmailStatus` in
  `FRONTEND/src/api/emailMapper.ts` and render it through
  `FRONTEND/src/lib/verdict.ts`. Do not add new `score >= N` checks in pages.
- Authentication results (`pass`, `fail`, `softfail`, `neutral`, `temperror`,
  `permerror`, `none`) keep their real value. Only an explicit `pass` is good;
  show confidence and evidence coverage only when the backend reports them.
- Do not invent numbers, reputations or confidence values the backend did not
  send; show "—" or "unavailable".

## Git

- Work on a feature branch. Never push to `main`, and never rewrite its
  history unless the owner explicitly asks.
- Commits are authored as `yohan-987` with no `Co-Authored-By` or other
  attribution trailers, and no "Generated with" line in PR descriptions.
- Fetch full history (`git fetch --unshallow`) before amending, rebasing or
  rewriting anything; doing it in a shallow clone silently drops parent
  commits.
- Keep `BUG_HUNTING.md` current: every bug fix or new finding updates the
  findings list and adds a row to its commit log in the same commit.
- Known pre-existing issue: `npm run typecheck` fails on
  `InfrastructurePage.tsx` (`cytoscape` has no exported `Stylesheet`). It is
  unrelated to most changes; do not hide it, and do not fix it unless asked.
