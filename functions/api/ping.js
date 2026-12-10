export async function onRequestGet(context) {
  return new Response(
    JSON.stringify({
      ok: true,
      service: "kaels-notes",
      timestamp: new Date().toISOString(),
      colo: context.request.cf?.colo ?? null,
    }),
    {
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      },
    }
  );
}
