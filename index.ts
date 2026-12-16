import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};

const deviceIdPattern = /^CLD-[A-Z0-9-]{4,80}$/i;

function respond(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json", "Cache-Control": "no-store" }
  });
}

Deno.serve(async (request: Request) => {
  if (request.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (request.method !== "POST") return respond(405, { error: "Method not allowed" });

  const authorization = request.headers.get("Authorization");
  if (!authorization?.startsWith("Bearer ")) {
    return respond(401, { error: "Authentication is required" });
  }

  const projectUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY") ?? Deno.env.get("SUPABASE_PUBLISHABLE_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!projectUrl || !anonKey || !serviceRoleKey) {
    return respond(500, { error: "Relay function is not configured" });
  }

  try {
    const callerClient = createClient(projectUrl, anonKey);
    const { data: userData, error: authError } = await callerClient.auth.getUser(
      authorization.slice("Bearer ".length)
    );
    if (authError || !userData.user) return respond(401, { error: "Invalid authentication" });

    let body: Record<string, unknown>;
    try {
      body = await request.json();
    } catch {
      return respond(400, { error: "Request body must be valid JSON" });
    }
    const adminClient = createClient(projectUrl, serviceRoleKey);
    const { data: sender, error: senderError } = await adminClient
      .from("device_profiles")
      .select("device_id")
      .eq("user_id", userData.user.id)
      .maybeSingle();
    if (senderError) return respond(500, { error: "Could not resolve sender identity" });
    if (!sender) return respond(403, { error: "Register this device before sending" });

    let event: string;
    let recipientId: unknown;
    let payload: Record<string, unknown>;

    if (body?.type === "message") {
      const expected = ["body", "id", "recipientId", "timestamp", "type"];
      if (
        Object.keys(body).sort().join(",") !== expected.sort().join(",") ||
        typeof body.id !== "string" ||
        !body.id ||
        body.id.length > 100 ||
        typeof body.recipientId !== "string" ||
        !deviceIdPattern.test(body.recipientId) ||
        body.recipientId === sender.device_id ||
        typeof body.body !== "string" ||
        !body.body.trim() ||
        body.body.length > 10000 ||
        new TextEncoder().encode(body.body).byteLength > 40000 ||
        typeof body.timestamp !== "string" ||
        !Number.isFinite(Date.parse(body.timestamp))
      ) {
        return respond(400, { error: "Invalid message packet" });
      }

      event = "message";
      recipientId = body.recipientId;
      payload = {
        id: body.id,
        senderId: sender.device_id,
        recipientId,
        timestamp: body.timestamp,
        body: body.body
      };
      const { error: queueError } = await adminClient.from("message_queue").upsert({
        id: body.id,
        sender_id: sender.device_id,
        recipient_id: body.recipientId,
        message_timestamp: body.timestamp,
        body: body.body
      }, { onConflict: "id", ignoreDuplicates: true });
      if (queueError) return respond(500, { error: "Could not queue message" });
    } else if (body?.type === "poll") {
      const { data: queued, error: queueError } = await adminClient
        .from("message_queue")
        .select("id, sender_id, recipient_id, message_timestamp, body")
        .eq("recipient_id", sender.device_id)
        .order("created_at", { ascending: true })
        .limit(100);
      if (queueError) return respond(500, { error: "Could not read queued messages" });
      return respond(200, {
        packets: (queued || []).map((item) => ({
          id: item.id,
          senderId: item.sender_id,
          recipientId: item.recipient_id,
          timestamp: item.message_timestamp,
          body: item.body
        }))
      });
    } else if (body?.type === "ack") {
      const expected = ["ids", "type"];
      if (
        Object.keys(body).sort().join(",") !== expected.sort().join(",") ||
        !Array.isArray(body.ids) ||
        body.ids.length > 100 ||
        body.ids.some((id) => typeof id !== "string" || !id || id.length > 100)
      ) {
        return respond(400, { error: "Invalid delivery acknowledgement" });
      }
      const { error: deleteError } = await adminClient.from("message_queue")
        .delete()
        .eq("recipient_id", sender.device_id)
        .in("id", body.ids);
      if (deleteError) return respond(500, { error: "Could not acknowledge messages" });
      return respond(200, { acknowledged: body.ids.length });
    } else {
      return respond(400, { error: "Unsupported relay event" });
    }

    const broadcastResponse = await fetch(`${projectUrl}/realtime/v1/api/broadcast`, {
      method: "POST",
      headers: {
        apikey: serviceRoleKey,
        Authorization: `Bearer ${serviceRoleKey}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        messages: [{ topic: `device:${recipientId}`, event, payload, private: true }]
      })
    });
    if (!broadcastResponse.ok) {
      const details = await broadcastResponse.text();
      return respond(502, {
        error: "Supabase Realtime did not accept the message",
        details: details.slice(0, 500)
      });
    }
    return respond(202, { accepted: true });
  } catch {
    return respond(500, { error: "Relay could not process the request" });
  }
});
