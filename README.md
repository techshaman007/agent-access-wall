# Agent Access Wall

**Live cinematic demo:** https://agent-access-wall-x7k2.pages.dev

**Visual demo source:** [`web-cinematic/index.html`](web-cinematic/index.html)

> "AI companies failed. Every time an AI agent goes online it hits the
> same wall. Catches access denied." — Douglass Robertson

## The wall

AI companies did not fail at intelligence. They failed at **identity
and permission**.

Every agent goes online looking like a bot: a datacenter IP, no
cookies, no history, an automated browser fingerprint. Cloudflare
scores each request 1–99 for "is this human," combining TLS
fingerprints, headers, IP reputation, and JavaScript checks — so an
anonymous agent reads as hostile before it does anything, and gets a
challenge page or an outright block ([eased.ai, "Why does Cloudflare
block my AI agent?", 14 Dec 2026](http://eased.ai/blog/why-cloudflare-blocks-ai-agents/);
[statproxies.com, "Why Your AI Agent Gets Blocked by Cloudflare",
23 Jul 2026](https://www.statproxies.com/blog/why-ai-agents-get-blocked-cloudflare)).

This is now deliberate policy, not just accidents. In September 2026
Cloudflare changed its defaults so new domains block "Agent" and
"Training" traffic on ad-supported pages while search stays allowed —
agents and humans are now different classes of visitor
([dev.to, "Your Agents Are Getting Blocked. The Platform War Is
Here."](https://dev.to/max_quimby/your-agents-are-getting-blocked-the-platform-war-is-here-283m)).
The same report, citing MIT Technology Review's October 2026
investigation, lists Amazon, Yelp, Delta, JPMorgan, and Charles
Schwab as actively blocking agent traffic, and notes agents failing
on Pizza Hut, Cars.com, and Amtrak simply because old bot detection
cannot tell a shopping agent from a credential-stuffing run.

## Why the wall exists

Money. An agent booking your flight does not see banner ads. An
agent comparison-shopping five retailers bypasses affiliate links.
So the web split in two: platforms where agents create value
(Vercel, GitHub, AWS) build agent lanes; platforms where agents
extract value (media, retail, ad-supported services) build walls
([dev.to, "Your Agents Are Getting Blocked"](https://dev.to/max_quimby/your-agents-are-getting-blocked-the-platform-war-is-here-283m)).

Both sides are rational. The missing piece is a way for an agent to
prove who sent it, what it is allowed to do, and who answers for it.

## The fix: an agent passport

The fix is not a smarter agent or a better disguise. It is signed
identity, official APIs (MCP is the emerging standard plug for
connecting an agent to real tools and data), least-privilege scopes,
human approval for consequential actions, and an audit log.

The agent shows up with **a name, a boss, and a hall pass**:

| Passport field | What it proves |
|---|---|
| `agent_id` | The name — which agent this is |
| `owner` | The boss — the accountable human or organization |
| `purpose` | Why it is here, in plain language |
| `scopes` | The hall pass — exactly which tools it may call |
| `expires_at` | When the hall pass stops working |
| `signature` | The owner really issued it; tampering breaks it |

The gate on the other side **denies by default and says exactly
why** — bad signature, expired, out of scope, or "consequential
tool, human approval required." Every decision, allowed or denied,
lands in an audit log. That is the access-denied wall, done right:
a door with a bouncer who can read, instead of a brick wall.

## What this repo demonstrates

`agent_access_wall.py` — Python standard library only, no
dependencies:

- Issue an HMAC-signed passport with owner, purpose, scopes, expiry.
- Verify signature and expiry before anything else.
- Check each tool call against the passport's scopes.
- Require an explicit human-approval flag for consequential tools
  (`payments.charge`, `messages.send`, `records.delete`) even when
  they are in scope.
- Append every decision to an audit log.

```bash
python3 agent_access_wall.py
```

```
== The wall, done right ==
ALLOWED: travel-agent-7 -> flights.search (in scope for purpose ...)
ACCESS DENIED: travel-agent-7 -> records.delete (out of scope ...)
ACCESS DENIED: travel-agent-7 -> flights.search (passport expired ...)
ACCESS DENIED: travel-agent-7 -> payments.charge (consequential tool ...)
ALLOWED: travel-agent-7 -> payments.charge (in scope for purpose ...)
Audit log: 5 decisions recorded, 2 allowed, 3 denied.
```

Tests (8, covering allowed / out-of-scope / expired /
approval-required / approved / tampered / wrong-secret / audit):

```bash
python3 -m unittest discover -s tests
```

## Honest labeling

This is a **teaching demo**, written clean-room for this repo. It is
not production auth. A real deployment would use asymmetric
signatures (verifiers never hold the signing secret), key rotation,
revocation, and a transport like MCP between agent and tools. The
demo secret in the code is labeled demo-only and protects nothing.

## License

MIT — for this demo repo only. See `LICENSE`.

---

*Douglass Robertson — Principal AI Architect. 36 years in technology,
3 years building AI systems. I develop, design, and implement systems
that work in the real world, in a production environment.*
