// Everything the earlier stages allowed is allowed here too, unless a forbid below matches.
// The earlier stages (registry, scopes, OpenFGA relationships, argument rules) decide who may call what.
@id("base")
permit (principal, action == Action::"tool.invoke", resource);
