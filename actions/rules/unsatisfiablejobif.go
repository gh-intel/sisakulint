package rules

import (
	"context"

	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// UnsatisfiableJobIf is the quality rule unsatisfiable-job-if: the if of a
// job that no event of the on of its workflow makes true, so GitHub skips
// the job in every run by that if alone (ir.OwnIf.Never). A literal false
// (if: false) is written to turn the job off and is not reported, nor is a
// job skipped only because a job it needs is, nor an if the IR does not
// read.
var UnsatisfiableJobIf lint.QualityRule = withQualityExamples(lint.WithQualityView[ir.JobOwnIfReader](unsatisfiableJobIf{}, ir.JobOwnIfView))

// UnsatisfiableJobIfID is the ID of unsatisfiable-job-if.
var UnsatisfiableJobIfID = lint.MustRuleID("unsatisfiable-job-if")

type unsatisfiableJobIf struct{}

func (unsatisfiableJobIf) QualityMeta() lint.QualityMeta { return unsatisfiableJobIfMeta }

func (unsatisfiableJobIf) Check(_ context.Context, c *lint.RuleContext, v ir.JobOwnIfReader) error {
	for _, j := range v.Jobs() {
		o := j.OwnIf()
		if o.Never && !o.Literal && o.Text != "" {
			c.Report(lint.FindingDraft{Location: c.At(j.At()), Args: UnsatisfiableJobIfNeverTrue{Condition: o.Text}})
		}
	}
	return nil
}

var unsatisfiableJobIfMeta = lint.QualityMeta{
	ID:       UnsatisfiableJobIfID,
	Problem:  "the if of a job is false on every event and activity type that the on of its workflow starts a run on, read by the event name, the activity type and what the payload of each event has (a push has no pull_request), so GitHub skips the job in every run; an if that is false by its value alone (if: false, if: ${{ false }}) is written to turn the job off and is not reported, nor is a job that is skipped only because a job it needs is skipped, nor an if that the linter does not read",
	Expected: "the if of every job is true on some event and activity type of the on of its workflow",
	Citations: []lint.Citation{
		lint.MustCitation(githubDocs + "content/actions/reference/workflows-and-actions/workflow-syntax.md"),
		lint.MustCitation(githubDocs + "content/actions/reference/workflows-and-actions/events-that-trigger-workflows.md"),
	},
	Targets: []lint.InputKind{lint.InputKindWorkflow},
	// The if of a job of a reusable workflow of another repository is not
	// read (ir.OwnIf): that workflow runs on the events of its caller,
	// which its own on does not give.
	UndetectedForms: []lint.UndetectedForm{
		{ID: lint.MustUndetectedFormID("remote-callee-if"), Text: "the if of a job of a reusable workflow of another repository (uses: owner/repo/.github/workflows/<file>@<ref>), even when the fact workflow.definition answers its content: the jobs of the reusable workflow run on the event of the calling job, which the on of the reusable workflow does not give, and the rule reads the if of a job only on the events of the on of its own workflow", Disposition: lint.Todo(lint.NeedSameFile)},
	},
	FindingKinds: []lint.QualityFindingKind{{FindingText: textUnsatisfiableJobIfNeverTrue}},
}
