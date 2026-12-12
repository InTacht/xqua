import unittest

import release_notes


class ReleaseNotesBreakingValidationTests(unittest.TestCase):
    def test_non_breaking_body_passes(self):
        release_notes.validate_breaking_changes(
            "0.4.0",
            "### Added\n\n- Compatible feature.\n",
        )

    def test_breaking_section_with_migration_and_rollback_passes(self):
        body = (
            "### Breaking Changes\n\n"
            "- **Impact**: `xqua foo` removes legacy flag `--old`.\n"
            "- **Migration**: Use `--new` instead; existing `~/.xqua` homes adopt automatically.\n"
            "- **Rollback**: Re-install v0.3.3 via `install.sh v0.3.3`; no home state is altered.\n"
        )
        release_notes.validate_breaking_changes("0.4.0", body)

    def test_breaking_section_missing_migration_fails(self):
        body = (
            "### Breaking Changes\n\n"
            "- **Impact**: removes `--old`.\n"
            "- **Rollback**: downgrade to v0.3.3.\n"
        )
        with self.assertRaises(SystemExit) as ctx:
            release_notes.validate_breaking_changes("0.4.0", body)
        self.assertIn("Mitigation/Migration", str(ctx.exception))

    def test_breaking_section_missing_rollback_fails(self):
        body = (
            "### Breaking Changes\n\n"
            "- **Impact**: removes `--old`.\n"
            "- **Mitigation**: pass `--new`.\n"
        )
        with self.assertRaises(SystemExit) as ctx:
            release_notes.validate_breaking_changes("0.4.0", body)
        self.assertIn("Rollback", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
