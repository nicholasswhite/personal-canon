# Public release checklist

No public push is authorized by completing this list. The owner must explicitly
approve the name, description, MIT license, and publication action.

- [ ] Run the complete clean-environment commands in `VERIFICATION.md`.
- [ ] Confirm tests, Ruff, mypy, package build, and the fictional end-to-end demo pass.
- [ ] Run `scripts/public_hygiene.py` with `PERSONAL_CANON_FORBIDDEN_TERMS` populated
      with private owner names, private paths, project codenames, and known
      identifiers. The public GitHub account and repository URL are intentional
      release metadata and are excluded from that private-term list.
- [ ] Inspect `git status`, `git ls-files`, staged diff, every branch/tag, and the
      complete Git history for personal data and secrets.
- [ ] Confirm no vault, control/index database, audit data, proposal data, token,
      `.env`, local configuration, handoff package, or generated runtime file is tracked.
- [ ] Confirm all examples are obviously fictional and are not transformed real biography.
- [ ] Confirm a clean clone can install and test without a private vault or internet at runtime.
- [ ] Confirm Windows and Linux CI cover supported Python versions.
- [ ] Review dependency licenses and vulnerability advisories for the release date.
- [ ] Confirm default deny, deny precedence, sensitivity, revocation, and client
      self-grant resistance have automated negative tests.
- [ ] Confirm rejected and stale proposals cannot mutate Markdown; accepted changes
      are attributable and atomic.
- [ ] Confirm audit entries omit tokens and full query/result text.
- [ ] Confirm gateway health and error responses expose no private paths or stack traces.
- [ ] Build the sdist/wheel and inspect their file lists for runtime/private content.
- [ ] Review the documented same-user isolation limitation prominently.
- [ ] Obtain explicit owner approval before pushing or creating any public release.
