# Changelog entries

A change that users notice adds a file here. At a release the files become the version's section
in [CHANGELOG.md](../CHANGELOG.md). The file is called `<name>.<topic>.md`, for example
`caddy-admin-port.services.md`. The name has lower case letters, digits and hyphens. The topic is
the heading the entry goes under:

| Topic | Heading |
|---|---|
| `update` | Before you update: what users have to do or check first |
| `logins` | Confined logins |
| `services` | Services |
| `system` | System and builds |
| `tools` | Tools |
| `tests` | Tests |

The file is a Markdown list with one item or more:

```markdown
- Caddy starts and reloads. It may open its admin port 2019 now, which has a type of its own.
  [#175](https://github.com/WitteShadovv/nixos-selinux/issues/175), reported by d0s1s.
```

- Start with what changed for the user. Say who reported it.
- Each entry has to make sense alone, because other files end up around it.
- Write links as seen from the top of the repository, such as `docs/recipes.md#secrets`.
- `just changelog check` checks the names and the format. CI does that too.
