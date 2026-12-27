// Fixture path used to exercise safe PR diff-scope mapping (maps to /api/health).
export async function GET() {
  return Response.json({ status: "ok", service: "example-fixture" });
}
