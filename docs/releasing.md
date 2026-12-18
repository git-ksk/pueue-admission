# Release process

Use one GitHub milestone per target version. Keep roadmap phases separate. Assign issues only when their release target is agreed; move deferred issues explicitly and document the reason.

Before publishing:
- Review every roadmap exit criterion and milestone issue; closing issues alone is insufficient.
- Require passing regression CI, isolated real-daemon integration and fault/restart tests, migration and rollback evidence, and independent review.
- Verify supported platform versions, installer/uninstaller, security boundaries and operator documentation.
- Update CHANGELOG.md and README.md through a reviewed PR. Verify main CI on the exact release commit.
- Obtain maintainer approval before creating an immutable v-prefixed SemVer tag and GitHub Release. Publish release notes and verified artifacts with checksums when applicable.
- Close the milestone only after publication and verification. Never silently replace a published tag or artifact.

This is a planned process; no release or production deployment is authorized by this document.
