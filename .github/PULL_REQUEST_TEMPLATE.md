## Summary

<!-- Brief description of the changes (1-3 sentences) -->

## Type of Change

<!-- Check all that apply -->

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that would cause existing functionality to change)
- [ ] Performance improvement
- [ ] Refactoring (no functional changes)
- [ ] Documentation update
- [ ] CI/CD changes
- [ ] Dependencies update

## Component(s) Affected

<!-- Check all that apply -->

- [ ] exarch-core
- [ ] exarch-python
- [ ] exarch-node
- [ ] exarch-cli
- [ ] Benchmarks
- [ ] Documentation

## Changes

<!-- Describe your changes in detail -->

-
-
-

## Related Issues

<!-- Link any related issues using "Fixes #123" or "Related to #456" -->

## Testing

<!-- Describe how you tested your changes -->

- [ ] Added unit tests
- [ ] Added integration tests
- [ ] Ran existing test suite
- [ ] Tested manually

**Test commands run:**
```bash
cargo nextest run --workspace --all-features --exclude exarch-python --exclude exarch-node
```

## Performance Impact

<!-- If applicable, describe performance implications -->

- [ ] No performance impact
- [ ] Performance improvement (include benchmark results)
- [ ] Potential performance regression (justified because...)

## Security Considerations

<!-- If applicable, describe security implications -->

- [ ] No security implications
- [ ] Security improvement
- [ ] Reviewed for security vulnerabilities

## Documentation

<!-- Check all that apply -->

- [ ] Code comments added/updated
- [ ] README updated
- [ ] API documentation updated
- [ ] CHANGELOG.md updated (for user-facing changes)

## Checklist

<!-- Ensure all items are completed before requesting review -->

- [ ] My code follows the project's style guidelines
- [ ] I have run `cargo +nightly fmt --all`
- [ ] I have run `cargo clippy` with no warnings
- [ ] I have run the test suite successfully
- [ ] I have updated documentation as needed
- [ ] My changes do not introduce new compiler warnings
- [ ] I have added tests that prove my fix/feature works
- [ ] New and existing tests pass locally

## Screenshots / Recordings

<!-- If applicable, add screenshots or recordings to demonstrate the changes -->

## Additional Notes

<!-- Any additional context or notes for reviewers -->
