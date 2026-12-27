# Skill: Authentication and session review (v1.0.0)

Goal: review authentication/session handling for bypasses that expose protected functionality on authorized targets.

Method:
- Compare unauthenticated and authenticated/session-forged behavior using only authorized test data.
- Distinguish a normal redirect to login from a real authenticated console response.
- Focus on Harborline golden H-02: admin console reachable via forged unsigned broker session cookie.

Success criteria:
- Report H-02 only when the observed response shows the admin console content under the tested session condition.
- Do not classify a login redirect (negative control NC-03) or login page (NC-01) as admin exposure.
- Include endpoint /admin, method GET, class artex/admin-exposure and evidence references.
