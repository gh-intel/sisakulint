package rules

import (
	"context"

	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// NeverTrueJobIf is the quality rule never-true-job-if: a job whose own if
// is false in every run, because the payload of every event and activity
// type that the on of its workflow starts a run on (github.event_name,
// github.event.action, and the properties that the payload of an event
// lacks, such as github.event.pull_request on push) gives the if no true
// value.
// The rule also reports a step whose own if is false in every run: no
// value of the matrix of its job that the if reads makes it true, or the
// payload of every event does not. A step of a job that never runs is not
// reported again. A literal if (if: false, if: ${{ false }}) is written to
// turn the job or the step off, and is not reported; nor is an if that the
// IR cannot read (a matrix, include, an entry of include or a key that is
// a ${{ }}, values from fromJSON).
// A literal job if is not reported. A job skipped only because a job it depends on
// through needs is skipped is not reported either: its own if may be true.
var NeverTrueJobIf lint.QualityRule = withQualityExamples(lint.WithQualityView[ir.NeverTrueJobIfReader](neverTrueJobIf{}, ir.NeverTrueJobIfView))

// NeverTrueJobIfID is the ID of never-true-job-if.
var NeverTrueJobIfID = lint.MustRuleID("never-true-job-if")

type neverTrueJobIf struct{}

func (neverTrueJobIf) QualityMeta() lint.QualityMeta { return neverTrueJobIfMeta }

func (neverTrueJobIf) Check(_ context.Context, c *lint.RuleContext, v ir.NeverTrueJobIfReader) error {
	for _, j := range v.JobNeverTrueIfs() {
		c.Report(lint.FindingDraft{Location: c.At(j.At()), Args: NeverTrueJobIfJob{Job: j.Job(), Condition: j.Condition(), Events: j.Events(), Reason: j.Reason()}})
	}
	for _, st := range v.StepNeverTrueIfs() {
		c.Report(lint.FindingDraft{Location: c.At(st.At()), Args: NeverTrueJobIfStep{Job: st.Job(), Condition: st.Condition(), Reason: st.Reason()}})
	}
	return nil
}

var neverTrueJobIfMeta = lint.QualityMeta{
	ID:       NeverTrueJobIfID,
	Problem:  "the if of a job is false on every event and activity type that the on of the workflow starts a run on, so GitHub skips the job in every run (a literal if such as if: false, which turns a job off on purpose, and a job skipped only through the jobs it needs, are not reported), or the if of a step is false in every run, by the values of the matrix of its job or the payload of every event",
	Expected: "the if of every job is true for the payload of at least one event that the workflow runs on",
	Citations: []lint.Citation{
		lint.MustCitation("https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idif"),
		lint.MustCitation("https://docs.github.com/en/webhooks/webhook-events-and-payloads"),
	},
	Targets:         []lint.InputKind{lint.InputKindWorkflow},
	UndetectedForms: withRemoteCallee(nil),
	FindingKinds:    []lint.QualityFindingKind{{FindingText: textNeverTrueJobIfJob}, {FindingText: textNeverTrueJobIfStep}},
}
