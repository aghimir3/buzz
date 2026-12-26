/** The browser pages: choosing how to sign in, and what went wrong. */
import type { ProviderId } from "./config.ts";

const LOGOS: Record<ProviderId, string> = {
  google: `<svg viewBox="0 0 18 18" aria-hidden="true"><path fill="#4285F4" d="M17.64 9.2c0-.64-.06-1.25-.16-1.84H9v3.48h4.84a4.14 4.14 0 0 1-1.8 2.72v2.26h2.92c1.7-1.57 2.68-3.88 2.68-6.62z"/><path fill="#34A853" d="M9 18c2.43 0 4.47-.8 5.96-2.18l-2.92-2.26c-.8.54-1.84.86-3.04.86-2.34 0-4.33-1.58-5.04-3.71H.96v2.33A9 9 0 0 0 9 18z"/><path fill="#FBBC05" d="M3.96 10.71a5.4 5.4 0 0 1 0-3.42V4.96H.96a9 9 0 0 0 0 8.08l3-2.33z"/><path fill="#EA4335" d="M9 3.58c1.32 0 2.51.45 3.44 1.35l2.58-2.59A9 9 0 0 0 .96 4.96l3 2.33C4.67 5.16 6.66 3.58 9 3.58z"/></svg>`,
  microsoft: `<svg viewBox="0 0 21 21" aria-hidden="true"><path fill="#f25022" d="M1 1h9v9H1z"/><path fill="#7fba00" d="M11 1h9v9h-9z"/><path fill="#00a4ef" d="M1 11h9v9H1z"/><path fill="#ffb900" d="M11 11h9v9h-9z"/></svg>`,
};
export const NAMES: Record<ProviderId, string> = {
  google: "Google",
  microsoft: "Microsoft",
};

export const STYLE = `
:root{color-scheme:light dark;--page:#f6f6f7;--card:#fff;--text:#1b1b1f;--quiet:#5d5d66;--line:#c9c9d0}
@media (prefers-color-scheme:dark){:root{--page:#161618;--card:#212124;--text:#f2f2f4;--quiet:#a9a9b2;--line:#4a4a52}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--page);color:var(--text);font:16px/1.5 system-ui,sans-serif}
main{width:100%;max-width:380px;padding:32px;background:var(--card);border-radius:16px}
h1{margin:0 0 4px;font-size:24px;line-height:1.25}
p{margin:0 0 24px;color:var(--quiet)}
p[role=alert]{color:var(--text)}
a{display:flex;align-items:center;justify-content:center;gap:12px;min-height:48px;margin-top:12px;border:1px solid var(--line);border-radius:10px;color:inherit;font-weight:600;text-decoration:none}
a:hover{border-color:currentColor}
a:focus-visible{outline:3px solid #4285f4;outline-offset:2px}
svg{width:20px;height:20px}`;

const escape = (value: string) =>
  value.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);

const page = (title: string, body: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>${escape(title)}</title>
<style>${STYLE}</style>
</head>
<body>
<main>
<h1>${escape(title)}</h1>
${body}
</main>
</body>
</html>
`;

export function choicePage(
  choices: readonly { id: ProviderId; href: string }[],
  problem?: string,
) {
  const note = problem
    ? `<p role="alert">${escape(problem)}</p>`
    : "<p>Choose the account you use here. You return to Buzz when you’re done.</p>";
  const links = choices.map(
    ({ id, href }) =>
      `<a href="${escape(href)}">${LOGOS[id]}Continue with ${NAMES[id]}</a>`,
  );
  return page("Sign in to Buzz", `${note}\n${links.join("\n")}`);
}

export const problemPage = (problem: string) =>
  page("Couldn’t sign you in", `<p role="alert">${escape(problem)}</p>`);
