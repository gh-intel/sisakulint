package rules

import (
	"context"

	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// PrivateKeyInSecrets is the quality rule private-key-in-secrets: a step
// that passes an Actions secret to an input that takes a private key, for a
// project whose policy keeps private keys out of Actions secrets.
// The rule does not decide from the name of a secret that its value is a
// private key: it knows the inputs that their action.yml describes so.
var PrivateKeyInSecrets lint.QualityRule = withQualityExamples(lint.WithQualityView[ir.PrivateKeyInSecretsReader](privateKeyInSecrets{}, ir.PrivateKeyInSecretsView))

// PrivateKeyInSecretsID is the ID of private-key-in-secrets.
var PrivateKeyInSecretsID = lint.MustRuleID("private-key-in-secrets")

type privateKeyInSecrets struct{}

func (privateKeyInSecrets) QualityMeta() lint.QualityMeta { return privateKeyInSecretsMeta }

func (privateKeyInSecrets) Check(_ context.Context, c *lint.RuleContext, v ir.PrivateKeyInSecretsReader) error {
	for _, k := range v.PrivateKeyInputs() {
		c.Report(lint.FindingDraft{Location: c.At(k.At()), Args: PrivateKeyInSecretsSecretInput{Action: k.Action(), Input: k.Input(), Secrets: k.Secrets()}})
	}
	return nil
}

var privateKeyInSecretsMeta = lint.QualityMeta{
	ID:       PrivateKeyInSecretsID,
	Problem:  "a step passes an Actions secret to an input that takes a private key (the private key of a GitHub App, an SSH key), where the policy of the project keeps private keys in a key store that signs without giving out the key",
	Expected: "an input that takes a private key reads no Actions secret, and the job signs through a key store, such as a cloud KMS key that the workflow uses through OIDC",
	Citations: []lint.Citation{
		lint.MustCitation("https://github.com/actions/create-github-app-token/blob/main/action.yml"),
		lint.MustCitation("https://github.com/actions/checkout/blob/main/action.yml"),
		lint.MustCitation("https://github.com/webfactory/ssh-agent/blob/master/action.yml"),
	},
	Targets: []lint.InputKind{lint.InputKindWorkflow, lint.InputKindActionMetadata},
	UndetectedForms: withRemoteCallee([]lint.UndetectedForm{
		{ID: lint.MustUndetectedFormID("run-key-file"), Text: "a run that writes a secret to a file and uses the file as a key (echo \"$KEY\" > key.pem followed by openssl, ssh -i or a JWT signer): what the value of the secret is, and what the command does with the file, is not known from the workflow, and the name of a secret does not say that its value is a private key", Disposition: lint.Limitation(lint.DeciderRunTime)},
		{ID: lint.MustUndetectedFormID("other-action"), Text: "an input of an action other than actions/checkout (ssh-key), actions/create-github-app-token (private-key) and webfactory/ssh-agent (ssh-private-key) that takes a private key: the rule knows an input only when the action.yml of its action describes the input as a private key", Disposition: lint.Todo(lint.NeedFact)},
	}),
	FindingKinds: []lint.QualityFindingKind{{FindingText: textPrivateKeyInSecretsSecretInput}},
	// Storing a private key as an Actions secret is the usual practice, which
	// the README of actions/create-github-app-token shows: the rule runs for
	// the projects whose policy keeps private keys out of Actions secrets.
	DefaultRun: lint.DefaultRunNamed(),
}
