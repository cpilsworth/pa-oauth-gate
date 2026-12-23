import { securityHeaders } from "../browser/http";
const titles = {
  "order-history": "Your orders",
  "order-detail": "Order details",
  "order-cancellation": "Request cancellation",
  "agent-access": "Approvals and connected agents",
};
// Reuse Poppy blocks for dynamic URLs without publishing customer data to EDS.
export function commercePage(req: Request, block: keyof typeof titles) {
  const title = titles[block];
  const main = `<div><h1>${title}</h1><div class="${block}"><div><div></div></div></div></div>`;
  const html = new URL(req.url).pathname.endsWith(".plain.html")
    ? main
    : `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><meta name="access" content="protected">
<title>${title}</title><link rel="stylesheet" href="/styles/styles.css">
<script type="importmap">{"imports":{"@dropins/":"/scripts/__dropins__/"}}</script>
<script type="module" src="/scripts/scripts.js"></script></head>
<body class="appear"><header></header><main>${main}</main><footer></footer></body></html>`;
  return new Response(req.method === "HEAD" ? null : html, {
    headers: securityHeaders({
      "content-type": "text/html; charset=utf-8",
      "referrer-policy": "same-origin",
    }),
  });
}
