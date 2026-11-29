package rules

import (
	"slices"
	"testing"
)

func TestPrivateKeyInSecrets(t *testing.T) {
	got := qualityKinds(t, PrivateKeyInSecretsID, `on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
        with: {ssh-key: '${{ secrets.DEPLOY_KEY }}', token: '${{ secrets.T }}'}
      - uses: Actions/Create-GitHub-App-Token@v2
        with: {private-key: '${{ toJSON(secrets) }}'}
      - uses: webfactory/ssh-agent@v0.9.0
        with: {ssh-private-key: '${{ steps.k.outputs.pem }}'}
      - uses: actions/create-github-app-token@v2
        with: {private-key: '${{ secrets.GITHUB_TOKEN }}'}
      - run: echo "$K" > key.pem
        env: {K: '${{ secrets.APP_PRIVATE_KEY }}'}
`)
	want := []string{
		"private-key-in-secrets.secret-input: the input ssh-key of actions/checkout, which takes a private key, reads the secrets DEPLOY_KEY",
		"private-key-in-secrets.secret-input: the input private-key of actions/create-github-app-token, which takes a private key, reads the secrets *",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}
