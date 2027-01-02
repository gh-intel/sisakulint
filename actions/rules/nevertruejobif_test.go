package rules

import (
	"slices"
	"strings"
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
		{"needs", "on: push\njobs:\n  a:\n    runs-on: x\n    if: false\n    steps: [{run: a}]\n  b:\n    needs: a\n    runs-on: x\n    steps: [{run: a}]\n  c:\n    needs: a\n    runs-on: x\n    if: failure()\n    steps: [{run: a}]\n  d:\n    needs: a\n    runs-on: x\n    if: always()\n    steps: [{run: a}]\n", nil},
		{"unread", "on: push\njobs:\n  a:\n    runs-on: x\n    if: pull_request ${{ github.event.pull_request.merged }}\n    steps: [{run: a}]\n", nil},
		{"step-matrix", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    steps:\n      - run: a\n        if: matrix.os == 'windows'\n",
			[]string{"never-true-job-if.step: the if matrix.os == 'windows' of a step of the job a is false in every run: no value of matrix.os that the job's matrix gives makes the if true"}},
		{"step-matrix-true", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    steps:\n      - run: a\n        if: matrix.os == 'windows-latest'\n", nil},
		{"step-literal", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    steps:\n      - run: a\n        if: false\n", nil},
		{"step-job-off", "on: push\njobs:\n  a:\n    runs-on: x\n    if: false\n    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    steps:\n      - run: a\n        if: matrix.os == 'windows'\n", nil},
		{"step-expression-matrix", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix: ${{ fromJSON(vars.M) }}\n    steps:\n      - run: a\n        if: matrix.os == 'windows'\n", nil},
		{"step-expression-include", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        include: ${{ fromJSON(vars.M) }}\n    steps:\n      - run: a\n        if: matrix.part == 1\n", nil},
		{"step-expression-include-entry", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        include:\n          - ${{ fromJSON(vars.M) }}\n    steps:\n      - run: a\n        if: matrix.part == 1\n", nil},
		{"step-expression-include-key", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        include:\n          - ${{ vars.K }}: windows\n    steps:\n      - run: a\n        if: matrix.part == 1\n", nil},
		{"step-expression-key", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        ${{ vars.K }}: [windows]\n    steps:\n      - run: a\n        if: matrix.part == 1\n", nil},
		{"step-expression-include-beside-key", "on: push\njobs:\n  a:\n    runs-on: x\n    strategy:\n      matrix:\n        node: [1]\n        include: ${{ fromJSON(vars.M) }}\n    steps:\n      - run: a\n        if: matrix.part == 1\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := qualityKinds(t, NeverTrueJobIfID, tc.src)
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestNeverTrueJobIfConsequenceNeeds: the consequence of never-true-job-if.job
// says that a job that needs the skipped job runs when the if of the needing
// job is true after a skipped job, as an if with always() is, as
// jobs.<job_id>.needs of the GitHub docs says (#1039).
func TestNeverTrueJobIfConsequenceNeeds(t *testing.T) {
	c := textNeverTrueJobIfJob.Consequence
	if strings.Contains(c, "the jobs that need it do not run") {
		t.Errorf("the consequence says that every job that needs the job does not run: %s", c)
	}
	for _, s := range []string{"unless the if of the needing job", "always()"} {
		if !strings.Contains(c, s) {
			t.Errorf("the consequence does not have %q: %s", s, c)
		}
	}
}

// TestOpenMatrixStepRuns: a step whose if reads a name that only an include
// written as a ${{ }} may give is not read as skipped, so the other rules
// report it too.
func TestOpenMatrixStepRuns(t *testing.T) {
	rep, in := runAdded(t, map[string]string{".github/workflows/w.yml": "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        include: ${{ fromJSON(vars.M) }}\n    steps:\n      - if: matrix.part == 1\n        env:\n          TOKEN: ${{ secrets.TOKEN }}\n        run: echo \"$TOKEN\" | base64\n"})
	if got := marked(t, rep, in, SecretInLogID); len(got) == 0 {
		t.Error("no secret-in-log finding for the step")
	}
}
