package rules

import "github.com/gh-intel/sisakulint/actions/lint"

// This file is the one place that says which values the runner masks in the
// log and which it does not. derived-unmasked and part-unmasked, and the
// declarations that describe masking, take their text and citations from
// here.

// runnerMasksText is what the runner masks in the log of a run, and what it
// does not.
const runnerMasksText = "the runner masks what is registered (the value of each secret the job gets, each line of the value, the forms the encoders of the runner make of the value such as Base64, a JSON escape and a value without its quotes, and what ::add-mask:: registers) where the registered value is in a line of the log as it is; it does not mask a part of a registered value, or a value made from one"

// runnerMasksCites are the sources of runnerMasksText.
var runnerMasksCites = []lint.Citation{runnerSecretMasker, runnerValueEncoders, runnerMasker, runnerEncoders, secureUseSecrets}
