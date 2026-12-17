- Try to use this project and report issues
- Request any features that you'd like to see
- Contributing to coding is more than welcome

## Pull Requests

- Keep each PR to one change. Open an issue first for a large change or a new feature.
- For a bug fix, say how to reproduce the bug and how you checked the fix.

### Using AI tools

You may use AI tools to write code. You are still responsible for what you submit:

- Read every changed line before you open the PR, and be able to explain it.
- Check that the problem is real and that the change fixes it. Do not rely only on what the tool says.
- Answer review questions yourself instead of pasting a tool's reply.

We may close PRs that nobody has read or tested. The coding rules for both people and AI tools are in [AGENTS.md](AGENTS.md#code-changes).

## Useful Commands

### Run all tests
```
CLASH_DOCKER_TEST=1 cargo test --workspace -F "plus"
```
