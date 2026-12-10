# The three starter policies in Rego, for the P2.0 spike's OPA comparison only.
package gateway

import rego.v1

deny contains "classification-ceiling" if {
	input.principal.attrs.maxClassification < input.resource.attrs.classification
}

approval contains "autonomous-irreversible" if {
	input.principal.attrs.autonomy == "autonomous"
	input.resource.attrs.sideEffect == "irreversible"
}

approval contains "tier3-outside-business-hours" if {
	input.resource.attrs.riskTier == 3
	not input.context.withinBusinessHours
}

decision := {"deny": deny, "approval": approval}
