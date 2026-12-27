# accounts-go

The root package serves account and session operations. Read CONCEPT.md for scope and docs/design.md for storage and trust boundaries.

## Commands

- `task setup`: install the pinned tools and switch on the git hooks.
- `task check`: every check, in parallel. `task --list` names them, one `check:<name>` each.
- `task fmt`: format Python and Go code.
- `task generate`: refresh Go bindings after changing api/openapi.yaml or SQL.
- `task gitignore:sync`: render the managed region of the `.gitignore` again.

## Rules

- Every script is Python, standard library only, with a test in `tests/`.
- CI runs one job per check on `ubuntu-latest`. A new check is a task, a job and an entry in `.github/affected-checks.json`.
- No `CHANGELOG.md`: release-me writes it.
