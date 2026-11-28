import { NextResponse } from 'next/server';
import { destroySession } from '@/lib/auth';

export async function POST() {
  await destroySession();
  // Relative on purpose: the server binds loopback, so an absolute redirect built from the
  // request URL points the browser at http://127.0.0.1:3006/login — unreachable from any other
  // machine and from behind nginx. A bare Location keeps the browser on the host it used.
  return new NextResponse(null, { status: 303, headers: { Location: '/login' } });
}
