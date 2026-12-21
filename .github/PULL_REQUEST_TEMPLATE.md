<!-- The pull request title becomes the commit message. Use a conventional commit title,
     for example "fix(poller): count records without an id once". -->

## What and why

<!-- What changes, and what problem it solves. Link the issue if there is one. -->

## Checks

- [ ] I am on `.github/VOUCHED.md` (pull requests from anyone else are closed without review; see
      "Before you open a pull request" in CONTRIBUTING.md).
- [ ] If an AI agent wrote or helped write this change, it says so here, with the agent's name.
- [ ] `devbox run check` passes locally.
- [ ] New behaviour has a test that fails without the change.
- [ ] No real network data anywhere in the change: no real addresses, MAC addresses, device names or
      domains, in code, tests, fixtures, docs or this description (see CONTRIBUTING.md).
- [ ] If the output line, an option or a metric changed: `docs/schema.md`, the option help and the
      README are updated (`scripts/gen-readme-table.sh` regenerates the option table).
