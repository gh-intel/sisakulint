package rules

import "github.com/gh-intel/sisakulint/actions/lint"

// This file is the one place that says who reads the log of a workflow run
// and who reads an upload of one (an artifact, the results of a code
// scanning upload). readable-log and artifact-taken, and the declarations
// that restate them, take their text and citations from here.

const (
	// logReadersText is who reads the log of a run.
	logReadersText = "anyone signed in to GitHub reads the logs of a public repository (repo.public true), those with read access the logs of a private or internal one, where every member of the enterprise has read access to an internal one, for 90 days by default"

	// artifactReadersText is who reads an artifact.
	artifactReadersText = "anyone signed in with read access to the repository downloads the artifacts of its runs, on a public repository anyone with an account; from actions/upload-artifact v4 an artifact is there as soon as it is uploaded, before the run ends"

	// codeScanningReadersText is who reads the results of a code scanning
	// upload. The documentation does not decide it, so the text states the
	// assumption and the direction of the error.
	codeScanningReadersText = "the documentation cited here does not say who reads the results of a code scanning upload (a SARIF file); the registry assumes the readers of the alerts are those with read access to the repository, anyone on a public repository. If the results are readable by fewer, the rules that rely on this report a Finding that is a false alarm; if by more, they miss a Finding"
)

var (
	runLogs      = lint.MustCitation("https://github.com/github/docs/blob/ba6f6f9b9b31c4f0a991fbcb1005080526424804/content/actions/how-tos/monitor-workflows/use-workflow-run-logs.md")
	logRetention = lint.MustCitation("https://github.com/github/docs/blob/ba6f6f9b9b31c4f0a991fbcb1005080526424804/data/reusables/actions/about-artifact-log-retention.md")
	downloadDocs = lint.MustCitation("https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts")

	readableLog    = lint.MustPreconditionID("readable-log")
	artifactsTaken = lint.MustPreconditionID("artifact-taken")

	readableLogPre = lint.Precondition{ID: readableLog, Text: logReadersText, Cites: []lint.Citation{runLogs, logRetention, internalReaders}}

	artifactsTakenPre = lint.Precondition{
		ID:    artifactsTaken,
		Text:  artifactReadersText + "; " + codeScanningReadersText,
		Cites: []lint.Citation{downloadDocs},
	}
)
