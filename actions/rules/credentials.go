package rules

import (
	"context"

	"github.com/gh-intel/sisakulint/actions/facts"
	"github.com/gh-intel/sisakulint/actions/ir"
	"github.com/gh-intel/sisakulint/actions/lint"
)

// Credentials is the rule credentials: the password of a registry written
// in the workflow, which whoever reads the workflow reads. Whether
// the repository is public tells who that is, so a password gives a
// finding of each kind, on repo.public true and false. A password read
// from a configuration variable (vars.NAME) is not in the file, but GitHub
// keeps the value of a configuration variable as plain text, so such a
// password gives a finding of the kind credentials.configuration-variable
// whatever repo.public is.
var Credentials lint.Rule = withExamples(lint.WithView[ir.CredentialsReader](credentials{}, ir.CredentialsView))

// CredentialsID is the ID of credentials.
var CredentialsID = lint.MustRuleID("credentials")

type credentials struct{}

func (credentials) Meta() lint.Meta { return credentialsMeta }

var passwordExpr = lint.MustInconclusiveKindID("password-expr")

func (credentials) Check(_ context.Context, c *lint.RuleContext, v ir.CredentialsReader) error {
	for _, r := range v.RegistryCredentials() {
		switch r.PasswordForm() {
		case ir.PasswordFormLiteral:
			at := c.At(r.PasswordAt())
			c.Report(lint.FindingDraft{Location: at, Anchor: "public", Args: CredentialsPublic{Container: r.Container()}, Condition: isPublic(c)})
			c.Report(lint.FindingDraft{Location: at, Anchor: "private", Args: CredentialsPrivate{Container: r.Container()}, Condition: factCond(facts.RepoPublic{Repo: c.Repo()}, false)})
		case ir.PasswordFormVariable:
			c.Report(lint.FindingDraft{Location: c.At(r.PasswordAt()), Anchor: "configuration-variable", Args: CredentialsConfigurationVariable{Container: r.Container(), Password: r.PasswordText()}})
		case ir.PasswordFormOther:
			c.Inconclusive(lint.InconclusiveDraft{KindID: passwordExpr, Location: c.At(r.PasswordAt()), Note: r.PasswordText() + " reads a context other than secrets and vars, or reads vars only to decide which value is the password; whether its value is written in the repository is not known"})
		}
	}
	return nil
}

// credentialsCVSS is what the password opens: the registry, past the
// workflow's run, which it does not harm as such.
func credentialsCVSS(pr lint.Metric[lint.PrivilegesRequired]) lint.CVSS {
	return lint.CVSS{
		AV: metric(lint.AttackVectorNetwork, "the attacker reads the workflow file over the network"),
		AC: metric(lint.AttackComplexityLow, "the password is in the file as it is"),
		AT: metric(lint.AttackRequirementsNone, "nothing else is needed: the registry takes the password"),
		PR: pr,
		UI: metric(lint.UserInteractionNone, "nobody does anything"),
		VC: metric(lint.ImpactNone, "the workflow's run is not harmed as such"),
		VI: metric(lint.ImpactNone, "the workflow's run is not harmed as such"),
		VA: metric(lint.ImpactNone, "the workflow's run is not harmed as such"),
		SC: metric(lint.ImpactHigh, "the attacker pulls the private images of the account"),
		SI: metric(lint.ImpactHigh, "an account that may push lets them push images of theirs, which whoever runs them runs"),
		SA: metric(lint.ImpactLow, "they can delete what the account may"),
	}
}

// The kind credentials.configuration-variable comes from a finding of
// gitsune (gh-intel/gitsune, a penetration test of the GitHub platform on
// github-emulator): the scenario GTS-S-ad464326fe of its loop, handed over
// as gh-intel/gh-intel#553. In the scenario, an app installed only on a
// public repository of an organization read the value of an organization
// configuration variable (visibility all) through
// GET /repos/{owner}/{repo}/actions/organization-variables, and the oracle
// of gitsune recorded the value as disclosed. A replay in the lab on
// github-emulator 059a18bc gave the same (oracle finding GTS-70495c2911),
// the app read and wrote the configuration variables of the repository,
// and the REST API gave only the names of the secrets. The emulator runs no
// workflow, so what the kind says about the log of a workflow run (the
// runner does not mask the value) rests on the documentation of GitHub
// (variableConceptDocs), not on gitsune.
//
// The kind leaves out the readers of the log of a workflow run. A run of
// github.com read a configuration variable in container.credentials.password,
// and the log of the run did not show the value: the runner gives the
// password to docker login on the standard input. The kind does not check
// whether another step prints the value.

// variableCVSS is credentialsCVSS for a password kept in a configuration
// variable: the value is not in the file, and is read from the REST API.
func variableCVSS() lint.CVSS {
	b := credentialsCVSS(metric(lint.PrivilegesRequiredLow, "the value is read by one who has the Variables permission on the repository, or by an app or a token given that permission, on a public repository as on a private one"))
	b.AV = metric(lint.AttackVectorNetwork, "the attacker calls the REST API over the network")
	b.AC = metric(lint.AttackComplexityLow, "the value is plain text in the answer of the REST API")
	b.AT = metric(lint.AttackRequirementsPresent, "the attacker must hold a credential that may read the configuration variables of the repository")
	return b
}

var (
	plainTextVariable     = lint.MustPreconditionID("plain-text-variable")
	variableConceptDocs   = lint.MustCitation(configurationVariableDocs + "content/actions/concepts/workflows-and-actions/variables.md")
	variableRESTDocs      = lint.MustCitation("https://docs.github.com/en/rest/actions/variables#get-a-repository-variable")
	variableAppPermission = lint.MustCitation("https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps#repository-permissions-for-variables")
	noVariableIncident    = metric(lint.ExploitMaturityUnreported, "no report was found of a registry password kept in a configuration variable taken and used")
)

var (
	readableFile         = lint.MustPreconditionID("readable-file")
	historyKeeps         = lint.MustPreconditionID("history-keeps")
	credentialDocs       = lint.MustCitation("https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idcontainercredentials")
	collaborators        = lint.MustCitation("https://docs.github.com/en/account-and-profile/reference/permission-levels-for-a-personal-account-repository#access-after-removing-a-collaborator")
	internalReaders      = lint.MustCitation("https://github.com/github/docs/blob/8b39dc44a066dda794bfacdd25653ff86324ef21/content/repositories/creating-and-managing-repositories/about-repositories.md")
	noCredentialIncident = metric(lint.ExploitMaturityUnreported, "no report was found of a password written in the credentials of a workflow's container taken and used")
)

var credentialsMeta = lint.Meta{
	ID:       CredentialsID,
	Problem:  "the password of a registry is written in the workflow, where whoever reads the repository reads it, and its history keeps it, or is read from a configuration variable (vars.NAME), whose value GitHub keeps as plain text",
	Expected: "the password is read from a secret of the repository, ${{ secrets.NAME }}",
	Facets:   lint.Facets{Weakness: []lint.Weakness{lint.WeaknessCredentialLeak}, AttackMeans: []lint.AttackMeans{lint.AttackMeansNone}},
	FindingKinds: []lint.FindingKind{
		{
			FindingText:     textCredentialsPublic,
			Attackers:       []lint.Attacker{lint.AttackerRepositoryReader},
			Preconditions:   []lint.PreconditionID{readableFile, historyKeeps},
			FactKinds:       []facts.Kind{facts.KindRepoPublic},
			CVSS:            credentialsCVSS(metric(lint.PrivilegesRequiredNone, "anyone reads the files of a public repository")),
			ExploitMaturity: noCredentialIncident,
		},
		{
			FindingText:     textCredentialsPrivate,
			Attackers:       []lint.Attacker{lint.AttackerRepositoryReader},
			Preconditions:   []lint.PreconditionID{readableFile, historyKeeps},
			FactKinds:       []facts.Kind{facts.KindRepoPublic},
			CVSS:            credentialsCVSS(metric(lint.PrivilegesRequiredLow, "the files of a private or internal repository are read by those with read access to it, every member of the enterprise for an internal one, the apps given its contents, and whoever has their tokens")),
			ExploitMaturity: noCredentialIncident,
		},
		// configuration-variable last: the examples of remote-callee are
		// made of the first true positive, public.yml
		{
			FindingText:     textCredentialsConfigurationVariable,
			Attackers:       []lint.Attacker{lint.AttackerVariableReader},
			Preconditions:   []lint.PreconditionID{plainTextVariable},
			CVSS:            variableCVSS(),
			ExploitMaturity: noVariableIncident,
		},
	},
	Threat: lint.Threat{
		Actors: []lint.Actor{{
			Attacker: lint.AttackerRepositoryReader,
			Via:      "reads the workflow file, or a clone or a fork of the repository",
			Gains:    []lint.Gain{lint.GainUseRegistryAccount},
		}, {
			Attacker: lint.AttackerVariableReader,
			Via:      "reads the value of the configuration variable that holds the password through the REST API",
			Gains:    []lint.Gain{lint.GainUseRegistryAccount},
		}},
		Preconditions: []lint.Precondition{
			{ID: readableFile, Text: "the workflow file is read by anyone in a public repository (repo.public true), and by those with read access, the apps given its contents and whoever has their tokens in a private or internal one, where every member of the enterprise has read access to an internal one; the runner gives the password to docker login as written", Cites: []lint.Citation{credentialDocs, internalReaders}},
			{ID: plainTextVariable, Text: "GitHub keeps the value of a configuration variable as plain text and does not register the value as a secret: the documentation of GitHub says that variables store non-sensitive configuration information, that variables render unmasked in build outputs, and that passwords belong in secrets; the REST API gives the value of a configuration variable to whoever may read the configuration variables of the repository, among them an app that has the Variables permission on the repository, and gives only the name of a secret", Cites: []lint.Citation{variableConceptDocs, variableRESTDocs, variableAppPermission}},
			{ID: historyKeeps, Text: "the history keeps the password after the file no longer has it, and one who had access keeps a clone, so only revoking it ends the exposure", Cites: []lint.Citation{collaborators}},
		},
	},
	Citations: []lint.Citation{cvss},
	Targets:   []lint.InputKind{lint.InputKindWorkflow},
	UndetectedForms: withRemoteCallee([]lint.UndetectedForm{
		{ID: lint.MustUndetectedFormID("action-input"), Text: "a credential written in the with of a step, such as the password of docker/login-action: which inputs of an action are credentials is not known", Disposition: lint.Todo(lint.NeedFact)},
		{ID: lint.MustUndetectedFormID("run-command"), Text: "a password written in a run: docker login -p", Disposition: lint.Todo(lint.NeedSameFile)},
	}),
	InconclusiveKinds: withRemoteCalleeUnknown([]lint.InconclusiveKind{
		{ID: passwordExpr, Text: "a password read from a context other than secrets and vars: env, inputs, matrix; a password that reads vars only to decide which value is the password, as in vars.USE_A == 'true' && secrets.A || secrets.B, where the rule does not follow which values the expression gives; also a container, or the services, written as a whole ${{ }}, whose credentials the rule does not see", Disposition: lint.Todo(lint.NeedSameFile)},
	}),
	FalsePositiveForms: []lint.FalsePositiveForm{
		{ID: lint.MustFalsePositiveFormID("private-repository"), Text: "a private or internal repository, where the password is credentials.private: whoever may read the repository reads it", FindingKinds: []lint.FindingKindID{kindCredentialsPublic}, FactKinds: []facts.Kind{facts.KindRepoPublic}},
	},
}
