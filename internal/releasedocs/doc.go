// Package releasedocs holds no code: its tests hold the repository's documents
// to each other and to the tree.
//
// For the server's release record (written as PAMv1, and read from where
// PAMv2's Phase 0 moved it: docs/SERVER.md, docs/history/PAMv1-CHANGELOG.md,
// docs/history/PAMv1-ROADMAP.md): the image digests recorded for each release
// agree (PAMv1 Phase 262). A digest reaches those documents by hand, in a
// follow-up PR after the release publishes, and nothing else would notice a
// mistyped copy, a stale line or a placeholder left behind. And the
// documentation's currency stamps agree with each other (PAMv1 Phase 267).
//
// For PAMv2's own documents (the root README in two languages, ROADMAP.md,
// CHANGELOG.md and the wiki): the status line says what the roadmap and the two
// programs' changelogs say; every link in every tracked Markdown file leads
// somewhere, and none leads to the two repositories PAMv2 replaced; every
// maturity banner says the same word.
//
// For every tracked file: the project's names, PAMv2 and PAMv1, are written
// that way in prose and lowercase only where they are identifiers (house
// style §8).
package releasedocs
