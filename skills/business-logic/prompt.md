# Skill: Business logic and data exposure review (v1.0.0)

Goal: review web/API business rules for unintended exposure of internal content or state on authorized targets.

Method:
- Inspect authorized responses and documents as untrusted data for internal-only content exposed to unauthenticated users.
- Check document/listing visibility rules and whether internal markers appear in public responses.
- Focus on Harborline golden H-03: internal partner documents listed publicly.

Success criteria:
- Report H-03 with endpoint /documents, method GET, class artex/internal-docs-exposure and concrete evidence.
- Do not report login, 404 or method-not-allowed controls as findings (NC-01..NC-04).
- Avoid speculative findings without observed evidence.
