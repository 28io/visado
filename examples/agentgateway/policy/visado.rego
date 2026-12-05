package authzen

import rego.v1

# visado sends resource.id as scheme://authority/path, action.name as the
# HTTP method, and the access token's scope in context.scope. Writes to
# /tickets need tickets.write; everything else needs tickets.read.

default allow := false

writes := {"POST", "PUT", "PATCH", "DELETE"}

needs := "tickets.write" if {
	input.action.name in writes
	contains(input.resource.id, "/tickets")
} else := "tickets.read"

allow if {
	needs in split(object.get(input.context, "scope", ""), " ")
}
