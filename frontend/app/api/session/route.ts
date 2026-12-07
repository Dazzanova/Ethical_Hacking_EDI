import { NextRequest, NextResponse } from "next/server";
import { CSRF_COOKIE, SESSION_COOKIE, SessionRegistryError, verifySession } from "@/lib/auth";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const token = request.cookies.get(SESSION_COOKIE)?.value;
  const csrf = request.cookies.get(CSRF_COOKIE)?.value || "";
  if (!token || !csrf) return NextResponse.json({ authenticated: false }, { status: 401 });
  try {
    const session = await verifySession(token, csrf);
    return NextResponse.json({
      authenticated: true,
      operator: { id: session.sub, name: session.name, role: session.role },
      csrfToken: session.csrf,
      expiresAt: session.exp,
    }, { headers: { "Cache-Control": "no-store" } });
  } catch (error) {
    if (error instanceof SessionRegistryError && error.status !== 401) {
      return NextResponse.json({ authenticated: false, detail: "Session validation is unavailable" }, { status: 503 });
    }
    const response = NextResponse.json({ authenticated: false }, { status: 401 });
    response.cookies.set(SESSION_COOKIE, "", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
      maxAge: 0,
    });
    response.cookies.set(CSRF_COOKIE, "", { secure: process.env.NODE_ENV === "production", sameSite: "lax", path: "/", maxAge: 0 });
    return response;
  }
}
