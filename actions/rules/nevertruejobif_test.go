package rules

import (
	"slices"
	"testing"
)

func TestNeverTrueJobIf(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"push", "on: push\njobs:\n  a:\n    runs-on: x\n    if: github.event.pull_request.merged == true\n    steps: [{run: a}]\n",
			[]string{"never-true-job-if.job: the if github.event.pull_request.merged == true of the job a is false on every event the workflow runs on (push): the payload of each of them makes it false"}},
		{"synchronize", "on:\n  pull_request:\n    types: [synchronize]\njobs:\n  a:\n    runs-on: x\n    if: github.event.pull_request.merged == true\n    steps: [{run: a}]\n",
			[]string{"never-true-job-if.job: the if github.event.pull_request.merged == true of the job a is false on every event the workflow runs on (pull_request (synchronize)): the payload of each of them makes it false"}},
		{"success", "on: pull_request_target\njobs:\n  a:\n    runs-on: x\n    steps: [{run: a}]\n  b:\n    needs: a\n    runs-on: x\n    if: contains(needs.*.result, 'failure')\n    steps: [{run: a}]\n",
			[]string{"never-true-job-if.job: the if contains(needs.*.result, 'failure') of the job b is false on every event the workflow runs on (pull_request_target (opened), pull_request_target (reopened), pull_request_target (synchronize)): GitHub adds success() to an if without a status check function, success() is true only when every job in needs succeeded, and the if is false then"}},
		{"closed", "on:\n  push:\n  pull_request:\n    types: [closed]\njobs:\n  a:\n    runs-on: x\n    if: github.event.pull_request.merged == true\n    steps: [{run: a}]\n", nil},
		{"literal", "on: push\njobs:\n  a:\n    runs-on: x\n    if: false\n    steps: [{run: a}]\n  b:\n    runs-on: x\n    if: ${{ false }}\n    steps: [{run: a}]\n", nil},
		{"needs", "on: push\njobs:\n  a:\n    runs-on: x\n    if: false\n    steps: [{run: a}]\n  b:\n    needs: a\n    runs-on: x\n    steps: [{run: a}]\n  c:\n    needs: a\n    runs-on: x\n    if: failure()\n    steps: [{run: a}]\n", nil},
		{"unread", "on: push\njobs:\n  a:\n    runs-on: x\n    if: pull_request ${{ github.event.pull_request.merged }}\n    steps: [{run: a}]\n", nil},
		{"step-matrix", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    steps:\n      - run: a\n        if: matrix.os == 'windows'\n",
			[]string{"never-true-job-if.step: the if matrix.os == 'windows' of a step of the job a is false in every run: no value of matrix.os that the job's matrix gives makes the if true"}},
		{"step-matrix-true", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    steps:\n      - run: a\n        if: matrix.os == 'windows-latest'\n", nil},
		{"step-literal", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    steps:\n      - run: a\n        if: false\n", nil},
		{"step-job-off", "on: push\njobs:\n  a:\n    runs-on: x\n    if: false\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    steps:\n      - run: a\n        if: matrix.os == 'windows'\n", nil},
		{"step-expression-matrix", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix: ${{ fromJSON(vars.M) }}\n    steps:\n      - run: a\n        if: matrix.os == 'windows'\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := qualityKinds(t, NeverTrueJobIfID, tc.src)
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNeverTrueJobIfConsequenceNeeds(t *testing.T) {
	// A job that needs a skipped job still runs when its if uses a status check
	// function such as always() (jobs.<job_id>.needs in the GitHub docs).
	want := "GitHub skips the job in every run, so the job and its steps never run; a job that needs it is skipped too, unless the if of that job uses a status check function such as always()"
	if got := textNeverTrueJobIfJob.Consequence; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
