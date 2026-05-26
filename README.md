# webacl

A **permissions lens** for your [Solid](https://solidproject.org) pod. Point it at
any resource or container and it answers two questions:

1. **Who can do what here?** — public / you / each named agent's
   Read · Write · Append · Control.
2. **Where does that access come from?** — the full **inheritance chain** from the
   resource up to your pod root: every `.acl` in the path, which one is actually in
   force, and whether access is the resource's own (`acl:accessTo`) or inherited
   from a container (`acl:default`).

It's the *audit / visualize* counterpart to [`explorer`](https://github.com/solid-apps/explorer)'s
inline per-row ACL editing — same Web Access Control model, focused on the
authorization graph.

## What it shows

- **Effective access** — read from the `WAC-Allow` response header (one `HEAD`),
  so it works **signed-out** and without read access to the `.acl` itself.
- **The chain** — `resource → parent → … → root`. Each node shows its `.acl`
  status:
  - **in force** — the effective ACL (own, via `accessTo`; or inherited, via a
    container's `default`).
  - **overridden** — an ancestor `.acl` that *would* apply if a closer one didn't.
  - **own only · no inherit** — has an `.acl` with no `default` rules, so it
    governs that container but doesn't cascade to children.
  - **no .acl** / **private** — nothing here, or you lack Control to read it.
  Click any node to re-point the lens at it; **root** is tagged.
- **Editing** — sign in with **Control** and edit (or create) the `.acl` at any
  node: add/remove authorizations, pick subjects (a WebID, *Public* via
  `foaf:Agent`, or *Authenticated* via `acl:AuthenticatedAgent`), toggle modes,
  and (for containers) mark a rule as `acl:default`. Editing an inherited
  resource creates an explicit **override** there. A guard warns if you'd remove
  all Control and lock yourself out.

## Data model — Web Access Control (WAC)

webacl doesn't invent a model; it reads and writes native WAC, the same way the
server resolves it:

- `.acl` companion docs, JSON-LD: `/foo` → `/foo.acl`, `/foo/` → `/foo/.acl`.
- `acl:Authorization` with `acl:accessTo` (this resource) / `acl:default`
  (cascades to contained resources); subjects via `acl:agent` (WebID) or
  `acl:agentClass` → `foaf:Agent` (public) / `acl:AuthenticatedAgent` (any
  signed-in agent); modes `acl:Read` · `acl:Write` · `acl:Append` · `acl:Control`.
- A resource with no own `.acl` inherits the closest ancestor container whose
  `.acl` carries `acl:default`, walking up to the pod root.

Vocab: `http://www.w3.org/ns/auth/acl#`.

## Interop

Declares `"handles": ["url"]`, so any app can hand off a resource URL via the
[intent bus](https://github.com/solid-apps/intents) ("open in webacl") and webacl
opens straight onto its permissions.

## Run

Static — open `index.html`, or install via the **store** to
`/public/apps/webacl/` on your pod. Sign-in is the universal `xlogin` pill;
reading effective access works signed-out, reading the rule chain and editing
need sign-in with Control.

AGPL-3.0-only.
